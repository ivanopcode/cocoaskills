from __future__ import annotations

from .terminal import shell_word, terminal_text

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from typing import TYPE_CHECKING, Any, Final, Protocol

from .tool_paths import ToolResolutionError, resolve_tool

from . import (
    adapters,
    audit_registry,
    build_repository_pipeline,
    canonical_urls,
    closure,
    consumers,
    dev_substitutions,
    dispatch,
    env_files,
    gc,
    git_admission,
    git_ops,
    gitignore_gate,
    mcp_project,
    hashing,
    hook_trust,
    hybrid,
    install_marker,
    locale,
    locking,
    manifest,
    mcp_configs,
    protocol_json,
    published_trees,
    shims,
    skillcheck,
    skillspec,
    snapshot,
    transactions,
    whitelist,
)
from . import build_https as build_https_module
from . import build_repository as build_repository_model
from . import build_ssh as build_ssh_module
from . import config as config_module
from . import source_identity as source_identity_mod
from .audit import detectors as audit_detectors
from .audit import pipeline as audit_pipeline
from .audit.capabilities import CapabilityManifest
from .audit.model import Severity
from .builds import cache as build_cache
from .builds import go_v1
from .builds import metadata as build_metadata
from .builds import planner as build_planner
from .builds import source as build_source
from .builds import toolchain as build_toolchain
from .config import GlobalConfig, ProjectConfig
from .skillspec import CommandSpec
from .sources import diagnostics as source_diagnostics
from .sources import errors as source_errors
from .sources import modes as source_modes
from .sources import publish as source_publish
from .sources import repository_policy
from .sources import transport as source_transport

if TYPE_CHECKING:
    from .sources.package_identity import PackageIdentity


class InstallError(Exception):
    pass


class InstallPostureError(InstallError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


_INSTALL_ORPHAN_RE = re.compile(r"^\..+\.(?:tmp|backup)-(\d+)$")


@dataclass(frozen=True)
class InstallOptions:
    dry_run: bool = False
    fix_gitignore: bool = False
    strict_tags: bool = False
    verbose: bool = False
    fetch: bool = False
    # Operator SSH selection for external build repositories, exactly as the
    # operator wrote it. Resolved once per run by capture_operator_ssh_credentials.
    ssh_identity: str | None = None
    ssh_agent: str | None = None
    ssh_known_hosts: str | None = None
    # True only when the CLI runs on an operator terminal; enables the
    # build-SSH precheck prompt. Never enabled for scripted runs.
    interactive: bool = False


@dataclass
class ProjectResult:
    alias: str
    path: Path
    status: str
    messages: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    builds: list[build_planner.BuildPlan] = field(default_factory=list)
    mcp_refusal_rows: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return bool(self.errors or self.mcp_refusal_rows)


class _McpPlanningRetry(build_planner.BuildPlanningError):
    """Retain the last known MCP rows across the shared planning retry loop."""

    def __init__(
        self, cause: build_planner.BuildPlanningError, plan: mcp_project.ProjectPlan
    ):
        super().__init__(cause.code, cause.detail)
        self.plan = plan


def failure_text(exc: BaseException, *, verbose: bool = False) -> str:
    """Operator-visible text for a failure recorded at an install boundary.

    Install boundaries report failures as strings, and ``str(exc)`` drops the
    notes and cause chain an exception carries. Notes hold actionable context;
    causes can hold the specific refusal hidden by a transport wrapper. Keep
    the outer stable code, use the deepest coded reason when a wrapper carries
    only a generic message. Preserve structured transport resolution detail
    and show the rest of the chain only in verbose mode.
    """

    chain = list(_failure_cause_chain(exc))
    message = _failure_message_with_specific_reason(exc, chain)
    if isinstance(exc, (git_ops.GitError, closure.ClosureError, manifest.ManifestError)) or any(isinstance(cause, (git_ops.GitError, closure.ClosureError, manifest.ManifestError)) for cause in chain):
        message = terminal_text(message)
    missing_error = next(
        (item for item in [exc, *chain] if isinstance(item, closure.MissingSystemCommandsError)),
        None,
    )
    if missing_error is not None:
        message = closure.format_missing_system_commands([
            closure.MissingSystemCommand(
                terminal_text(item.skill),
                terminal_text(item.command) if item.command is not None else None,
                terminal_text(item.hint) if item.hint is not None else None,
            )
            for item in missing_error.missing
        ])
    # Resolution errors already separate escaped data from owned hint layout.
    if not isinstance(exc, source_transport.TransportResolutionError) and (
        isinstance(exc, git_admission.GitAdmissionError) or any(
            isinstance(cause, git_admission.GitAdmissionError)
            and cause.code == git_admission.SSH_CREDENTIAL_UNUSABLE for cause in chain
        )
    ):
        message = terminal_text(message)
        repository = _validated_repository_identity(exc, chain)
        if repository is not None:
            safe_repository = terminal_text(repository)
            if safe_repository not in message:
                first_line, sep, rest = message.partition("\n")
                message = f"{first_line} for {safe_repository}{sep}{rest}"
    if isinstance(exc, git_admission.GitAdmissionError) and exc.failure_class:
        failure_class = (
            exc.failure_class
            if exc.failure_class in source_diagnostics.NEXT_BY_FAILURE_CLASS
            else "unclassified"
        )
        message += f"\nfailure class: {failure_class}\n" + source_diagnostics.transport_next_steps(
            failure_class, exc.hints
        )
    lines = [
        _sanitize_failure_secrets(message),
        *(_sanitize_failure_secrets(note) for note in getattr(exc, "__notes__", ())),
    ]
    if verbose and chain:
        lines.extend(_failure_cause_lines(chain, root=exc))
    return "\n".join(lines)


def _validated_repository_identity(
    exc: BaseException,
    chain: list[BaseException],
) -> str | None:
    for item in (exc, *chain):
        candidate = getattr(item, "repository", None)
        if isinstance(candidate, str) and candidate:
            try:
                return repository_policy.validate_canonical_identity(candidate)
            except repository_policy.RepositoryPolicyError:
                continue
    return None


def _transport_cause_next_lines(cause: BaseException) -> list[str]:
    if isinstance(cause, source_transport.TransportResolutionError):
        attempts = getattr(cause, "attempts", ())
        if isinstance(attempts, tuple) and attempts:
            return [
                source_diagnostics.transport_next_steps(
                    getattr(attempt, "classification", "unclassified"),
                    getattr(attempt, "hints", ()),
                    ordinal=attempt.ordinal if type(attempt.ordinal) is int else index,
                )
                for index, attempt in enumerate(attempts, 1)
            ]
        return []
    if isinstance(cause, git_admission.GitAdmissionError) and cause.failure_class:
        failure_class = (
            cause.failure_class
            if cause.failure_class in source_diagnostics.NEXT_BY_FAILURE_CLASS
            else "unclassified"
        )
        return [
            f"failure class: {failure_class}",
            source_diagnostics.transport_next_steps(failure_class, cause.hints),
        ]
    return []


def _failure_cause_lines(
    chain: list[BaseException], *, root: BaseException | None = None
) -> list[str]:
    rendered = [
        line
        for cause in chain
        if (line := _render_failure_cause(cause)) is not None
    ]
    if not rendered and root is not None:
        root_line = _render_failure_cause(root)
        if root_line is not None:
            rendered.append(root_line)
    if not rendered:
        return []
    return [
        "cause chain:",
        *(f"  caused by: {line}" for line in rendered),
    ]


def _failure_cause_chain(exc: BaseException) -> Iterator[BaseException]:
    seen = {id(exc)}
    current = exc
    while True:
        cause = current.__cause__
        if cause is None and not current.__suppress_context__:
            cause = current.__context__
        if cause is None or id(cause) in seen:
            return
        seen.add(id(cause))
        yield cause
        current = cause


def _coded_failure_parts(exc: BaseException) -> tuple[str | None, str | None]:
    if _FAILURE_CAUSE_RENDERERS.get(type(exc)) is not _render_coded_failure_cause:
        return None, None
    code = getattr(exc, "code", None)
    if not isinstance(code, str) or not code:
        return None, None
    detail: object
    if isinstance(exc, source_transport.TransportError):
        detail = exc.detail
    elif isinstance(exc, git_admission.GitAdmissionError):
        message = exc.args[0] if exc.args else ""
        prefix = f"{code}: "
        detail = message[len(prefix) :] if message.startswith(prefix) else None
    else:
        detail = getattr(exc, "detail", None)
    if isinstance(detail, str) and detail:
        return code, detail
    return code, None


def _render_coded_failure_cause(exc: BaseException) -> str | None:
    code, reason = _coded_failure_parts(exc)
    if code is None or reason is None:
        return None
    namespace = "go-v1 " if type(exc) is build_toolchain.ToolchainError else ""
    return _sanitize_failure_secrets(f"{namespace}{code}: {terminal_text(reason)}")


def _omit_failure_cause(_exc: BaseException) -> None:
    """Explicitly suppress causes without stable, whitelisted fields."""

    return None


_FAILURE_CAUSE_RENDERERS: dict[
    type[BaseException], Callable[[BaseException], str | None]
] = {
    build_toolchain.ToolchainError: _render_coded_failure_cause,
    build_planner.BuildPlanningError: _render_coded_failure_cause,
    git_admission.GitAdmissionError: _render_coded_failure_cause,
    source_errors.SourceError: _render_coded_failure_cause,
    source_errors.SourcePathConflictError: _render_coded_failure_cause,
    repository_policy.RepositoryPolicyError: _render_coded_failure_cause,
    source_transport.TransportError: _render_coded_failure_cause,
    source_transport.TransportFailure: _render_coded_failure_cause,
    source_transport.TransportResolutionError: _render_coded_failure_cause,
    build_source.BuildSourceError: _omit_failure_cause,
    build_source.InvalidSnapshotError: _omit_failure_cause,
    build_source.SnapshotMutationError: _omit_failure_cause,
}


def _render_failure_cause(exc: BaseException) -> str | None:
    """Render exact registered exception types only; unknown causes stay hidden."""

    renderer = _FAILURE_CAUSE_RENDERERS.get(type(exc))
    if renderer is None:
        return None
    return renderer(exc)


def _failure_message_with_specific_reason(
    exc: BaseException, chain: list[BaseException]
) -> str:
    message = str(exc)
    code, detail = _coded_failure_parts(exc)
    if code is None or detail is None:
        return message

    if isinstance(exc, source_transport.TransportResolutionError):
        return source_diagnostics.format_transport_exception(exc) or message

    specific_detail = detail
    for cause in chain:
        _cause_code, cause_detail = _coded_failure_parts(cause)
        if cause_detail:
            specific_detail = cause_detail
    if specific_detail == detail:
        return message
    if message.startswith(f"{code}: "):
        return f"{code}: {specific_detail}"
    if message.endswith(f": {detail}"):
        return f"{message[: -len(detail)]}{specific_detail}"
    return f"{code}: {specific_detail}"


def _sanitize_failure_secrets(text: str) -> str:
    """Apply structural credential redaction while preserving normal paths.

    Comparing the result itself avoids inferring redaction from marker counts:
    userinfo may already contain the marker. Private broker paths are kept out
    by rendering only registered typed causes, not by string-path heuristics.
    """

    return source_errors.sanitize_credentials(text)


@dataclass(frozen=True)
class SkillPlan:
    decl: manifest.SkillDecl
    resolved: git_ops.ResolvedRef
    repo: Path
    snapshot: Path
    spec: skillspec.SkillSpec


@dataclass(frozen=True)
class _MaterializationTarget:
    target_class: str
    identifier: str
    live_path: Path
    kind: transactions.TargetKind = "bytes"


@dataclass(frozen=True)
class _PublishedBuild:
    plan: build_planner.BuildPlan | None
    inspection: build_cache.CacheInspection | None
    marker: install_marker.MarkerBuild
    artifact_path: Path | None = None
    receipt_bytes: bytes | None = None
    build_source_identity: build_source.BuildSourceIdentity | None = None


class _MessageResult(Protocol):
    messages: list[str]


def require_install_posture(config: GlobalConfig) -> None:
    if config.security_posture == "hardened" and not config.allowed_sources:
        raise InstallPostureError("source_allowlist_empty", "configure allowed_sources before installing or updating")


def install(config: GlobalConfig, *, alias: str | None = None, options: InstallOptions | None = None) -> list[ProjectResult]:
    require_install_posture(config)
    options = options or InstallOptions()
    selected = _selected_projects(config, alias)
    results: list[ProjectResult] = []
    fetched_repos: set[Path] = set()
    spelling_guard = registry_spelling_guard(config)
    operator_search_path = build_toolchain.capture_operator_search_path()
    operator_ssh_credentials = _capture_operator_ssh_credentials(options)
    operator_https_token = _capture_operator_https_token()
    for project in selected:
        results.append(
            _install_project(
                config,
                project,
                options,
                fetched_repos=fetched_repos,
                operator_search_path=operator_search_path,
                operator_ssh_credentials=operator_ssh_credentials,
                operator_https_token=operator_https_token,
                spelling_guard=spelling_guard,
            )
        )
    if (
        not options.dry_run
        and any(result.status == "ok" for result in results)
        and not any(result.failed for result in results)
    ):
        try:
            with locking.ManagerHomeLock(config.path.parent) as home_lock:
                gc.collect_runtime(
                    config,
                    config.path.parent,
                    guard=home_lock,
                )
        except locking.LockOrderError:
            raise
        except locking.LockError as exc:
            successful = next(
                result for result in results if result.status == "ok"
            )
            successful.messages.append(
                f"{terminal_text(successful.alias)}: post-install garbage collection "
                f"skipped: {exc}"
            )
    return results


OPERATOR_HTTPS_TOKEN_ENV = "CSK_BUILD_HTTPS_TOKEN"
OPERATOR_HTTPS_USERNAME_ENV = "CSK_BUILD_HTTPS_USERNAME"
OPERATOR_HTTPS_HOST_ENV = "CSK_BUILD_HTTPS_HOST"


@dataclass(frozen=True)
class OperatorHTTPSToken:
    """The run-wide HTTPS override, captured once at process entry.

    ``token`` is excluded from ``repr`` for the same reason
    ``OperatorHTTPSCredentials.token_value`` is: an override that reaches a
    diagnostic is a disclosure.  ``host`` is the optional disclosure pin:
    unlike SSH, HTTPS basic auth *transmits* the secret to whichever host the
    manifest names, so an unpinned override trusts every build repository
    host in the closure.  With ``host`` set, only repositories on that host
    receive the token; every other repository resolves as if the override
    were absent.
    """

    username: str
    token: str = field(repr=False)
    host: str | None = None

    def covers(self, host: str) -> bool:
        return self.host is None or self.host == host


def _capture_operator_https_token() -> OperatorHTTPSToken | None:
    """Capture the run-wide HTTPS token selection at process entry.

    Returns the override when the operator set ``CSK_BUILD_HTTPS_TOKEN``,
    None otherwise.  Captured once, before any project-owned state can
    influence the environment; the value itself only ever reaches the fetch
    children's environment through the broker path.
    """

    token = os.environ.get(OPERATOR_HTTPS_TOKEN_ENV)
    if not token:
        return None
    username = os.environ.get(OPERATOR_HTTPS_USERNAME_ENV) or "token"
    host = (os.environ.get(OPERATOR_HTTPS_HOST_ENV) or "").strip().lower() or None
    return OperatorHTTPSToken(username=username, token=token, host=host)


def _capture_operator_ssh_credentials(
    options: InstallOptions,
) -> git_admission.OperatorSSHCredentials:
    """Resolve the operator SSH surface once, before any project work begins."""

    try:
        return git_admission.capture_operator_ssh_credentials(
            identity=options.ssh_identity,
            agent=options.ssh_agent,
            known_hosts=options.ssh_known_hosts,
        )
    except git_admission.GitAdmissionError as exc:
        raise InstallError(str(exc)) from exc


def registry_spelling_guard(config: GlobalConfig) -> canonical_urls.SpellingGuard:
    """One canonical-URL guard per command; the registry is scanned only if a
    repository is about to be cloned or fetched."""

    def load() -> list[canonical_urls.Declared]:
        from . import source_update

        return source_update.registry_declarations(config)

    return canonical_urls.SpellingGuard(load)


def _selected_projects(config: GlobalConfig, alias: str | None) -> list[ProjectConfig]:
    if alias is None:
        return list(config.projects.values())
    project = config.projects.get(alias)
    if project is None:
        raise InstallError(f"Unknown project alias: {terminal_text(alias)}")
    return [project]


def _install_project(
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    *,
    fetched_repos: set[Path],
    operator_search_path: build_toolchain.OperatorSearchPath | None,
    operator_ssh_credentials: git_admission.OperatorSSHCredentials | None = None,
    operator_https_token: OperatorHTTPSToken | None = None,
    spelling_guard: canonical_urls.SpellingGuard | None = None,
) -> ProjectResult:
    generation_probe = _project_generation_probe(config, project)
    attempts = 2 if options.dry_run else 3
    csk_home = config.path.parent
    project_lock = (
        ExitStack()
        if options.dry_run
        else locking.ProjectLock(csk_home, project.path)
    )
    with project_lock:
        for attempt in range(attempts):
            try:
                expected_generation = generation_probe.capture()
                return _install_project_once(
                    config,
                    project,
                    options,
                    fetched_repos=fetched_repos,
                    operator_search_path=operator_search_path,
                    operator_ssh_credentials=operator_ssh_credentials,
                    operator_https_token=operator_https_token,
                    generation_probe=generation_probe,
                    expected_generation=expected_generation,
                    spelling_guard=spelling_guard,
                )
            except build_planner.BuildPlanningError as exc:
                if exc.code != "concurrent_state_change":
                    result = ProjectResult(
                        alias=project.alias,
                        path=project.path,
                        status="failed",
                    )
                    result.errors.append(failure_text(exc, verbose=options.verbose))
                    return result
                if attempt + 1 < attempts:
                    continue
                result = ProjectResult(
                    alias=project.alias,
                    path=project.path,
                    status="failed",
                )
                message = failure_text(exc, verbose=options.verbose)
                if isinstance(exc, _McpPlanningRetry):
                    _record_mcp_failure(
                        result, exc.plan, exc, detail=message, dry_run=options.dry_run
                    )
                else:
                    result.errors.append(message)
                return result
    raise AssertionError("unreachable project planning retry state")


def _transaction_engine(csk_home: Path) -> transactions.TransactionEngine:
    return transactions.TransactionEngine(
        csk_home, pre_write_hook=source_publish.make_publication_hook(),
        pre_commit_hook=mcp_project.recheck_commit,
    )


def _concurrent_state_change(detail: str) -> build_planner.BuildPlanningError:
    return build_planner.BuildPlanningError("concurrent_state_change", detail)


def _capture_generation(
    probe: build_planner.GenerationProbe,
) -> dict[str, str]:
    return dict(probe.capture())


def _assert_generation_current(
    probe: build_planner.GenerationProbe,
    expected: Mapping[str, str],
    *,
    scope: str = "project",
) -> None:
    if _capture_generation(probe) != dict(expected):
        raise _concurrent_state_change(
            f"shared planning state changed before the atomic {scope} commit"
        )


def _install_schema2_once(
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    project_manifest: manifest.ProjectManifest,
    *,
    operator_search_path: build_toolchain.OperatorSearchPath | None,
    operator_ssh_credentials: git_admission.OperatorSSHCredentials | None = None,
    operator_https_token: OperatorHTTPSToken | None = None,
) -> ProjectResult:
    """Install one schema-2 project.

    The schema-2 lane refuses source development substitutions (new
    ``from`` selectors never gain them) and hybrid declarations, then
    delegates to the atomic source publisher: one recoverable
    transaction for lock, markers, runtime, context and adapters.
    Git members reach the network through the bounded transport with
    one Git tool provisioned per resolved endpoint, exactly like the
    external repository lane. External repository substitution is
    independent of source substitution and stays available for local
    packages; strict audit refuses every substitution before any
    planning side effect. Legacy schema-1 projects never reach here.
    """

    result = ProjectResult(alias=project.alias, path=project.path, status="ok")
    mcp_plan = None
    try:
        if project_manifest.schema_version == 3:
            mcp_plan = mcp_project.plan_project(
                project.path,
                project_manifest.agents or project.agents or config.default_agents,
                project_manifest.mcp_servers,
                config.path.parent,
            )
        dev_manifest = dev_substitutions.load_manifest(project.path)
        has_source_substitution = bool(dev_manifest.substitutions)
        has_external_substitution = bool(
            dev_manifest.build_repository_substitutions
        )
        strict_audit = config.audit.enabled and config.audit.mode == "strict"
        if (
            has_source_substitution or has_external_substitution
        ) and strict_audit:
            raise InstallError(
                f"Dev substitutions are active in {terminal_text(dev_substitutions.DEV_MANIFEST_NAME)}; "
                "strict audit refuses substituted installs"
            )
        if has_source_substitution or has_external_substitution:
            dev_substitutions.check_source_substitution_admission(
                selector_kind="from",
                operator_substitution=has_source_substitution,
                external_substitution=has_external_substitution,
                strict_audit=strict_audit,
            )
            for skill_name in sorted(dev_manifest.build_repository_substitutions):
                for repository_name, repository_substitution in sorted(
                    dev_manifest.build_repository_substitutions[skill_name].items()
                ):
                    selected = (
                        f"path {repository_substitution.path}"
                        if repository_substitution.path is not None
                        else f"git {repository_substitution.git} "
                        f"{repository_substitution.ref_kind} {repository_substitution.ref_value}"
                    )
                    result.messages.append(
                        f"{terminal_text(project.alias)}: BUILD REPOSITORY SUBSTITUTION "
                        f"{terminal_text(skill_name)}.{terminal_text(repository_name)} -> {terminal_text(selected)}"
                    )
        try:
            hybrid_decls = hybrid.load_hybrid_decls(config.path.parent)
        except hybrid.HybridError as exc:
            raise InstallError(str(exc)) from exc
        aliases = tuple(
            value
            for value in (project.alias, project.project_alias, project_manifest.project_alias)
            if value
        )
        applicable = [
            item
            for item in hybrid_decls
            if hybrid.applies_to_project(item, aliases=aliases, project_path=project.path)
        ]
        if applicable:
            raise InstallError(
                f"Hybrid skill declarations are not supported for schema-2 project '{terminal_text(project.alias)}'"
            )
        git_tools: dict[
            tuple[
                bool,
                git_admission.OperatorSSHCredentials | None,
                git_admission.OperatorHTTPSCredentials | None,
            ],
            git_admission.GitTool,
        ] = {}

        def endpoint_tool(
            endpoint: repository_policy.ResolvedEndpoint,
            limits: git_admission.Limits | None = None,
        ) -> git_admission.GitTool:
            """Provision one Git tool per resolved endpoint, memoized.

            Mirrors the external repository lane: credential
            resolution happens after the immutable plan selected the
            endpoint, and one static tool never represents both
            transports.
            """

            timeout_seconds = 10.0 if limits is None else limits.timeout_seconds
            deadline = None if limits is None else limits.deadline
            if operator_search_path is None:
                raise git_admission.GitAdmissionError(
                    git_admission.IDENTITY_INVALID,
                    "network source acquisition needs the captured operator "
                    "search path",
                )
            selected_ssh: git_admission.OperatorSSHCredentials | None
            selected_https: git_admission.OperatorHTTPSCredentials | None
            if endpoint.transport == "ssh":
                selected_ssh = _endpoint_ssh_credentials(
                    endpoint,
                    config,
                    operator_ssh_credentials,
                )
                selected_https = None
                selected = True
            else:
                selected_ssh = None
                selected_https = _endpoint_https_credentials(
                    endpoint,
                    config,
                    operator_https_token,
                    operator_search_path,
                )
                selected = False
            key = (selected, selected_ssh, selected_https)
            if key not in git_tools:
                git_tools[key] = _external_git_tool(
                    operator_search_path,
                    require_ssh=selected,
                    ssh_credentials=selected_ssh,
                    https_credentials=selected_https,
                    https_trust=git_admission.https_trust_args(config=config),
                    timeout_seconds=timeout_seconds,
                    deadline=deadline,
                )
            tool = git_tools[key]
            if endpoint.transport == "https":
                tool = replace(tool, https_trust_args=git_admission.https_trust_args(config=config))
            return tool

        # The mode is decided here, where the transport grant is
        # built: the publisher receives only the mode, so the frozen
        # lane cannot name the grant, the fetch flag or the policy
        # path. The acquisition workspace lives for the whole install;
        # the frozen mode carries no workspace to name it with.
        home = Path(os.path.abspath(config.path.parent))
        old_lock = source_publish.read_schema2_lock(project.path)
        with tempfile.TemporaryDirectory(
            prefix=".csk-source-acquired-"
        ) as workspace_tmp:
            mode = source_modes.select(
                home=home,
                old_lock=old_lock,
                fetch=options.fetch,
                workspace=Path(workspace_tmp),
                tool_for_endpoint=endpoint_tool,
                policy_path=config_module.source_policy_path(config.path),
            )
            outcome = source_publish.install_schema2(
                mode=mode,
                home=home,
                project_path=project.path,
                alias=project.alias,
                agents=project_manifest.agents
                or project.agents
                or config.default_agents,
                locale_value=project_manifest.locale or config.preferred_locale,
                adapter_mode=config.adapter_mode,
                dry_run=options.dry_run,
                config=config,
                operator_search_path=operator_search_path,
                substitutions=dev_manifest,
                ssh_credentials=operator_ssh_credentials,
                https_token=operator_https_token,
                interactive=options.interactive and not options.dry_run,
                mcp_plan=mcp_plan,
                fix_gitignore=options.fix_gitignore,
            )
        result.messages.extend(outcome.messages)
        return result
    except build_planner.BuildPlanningError as exc:
        if exc.code == "concurrent_state_change":
            if mcp_plan is not None:
                raise _McpPlanningRetry(exc, mcp_plan) from exc
            raise
        result.status = "failed"
        message = _schema2_failure_text(exc, verbose=options.verbose)
        if project_manifest.schema_version == 3:
            _record_mcp_failure(
                result,
                mcp_plan,
                exc,
                dry_run=options.dry_run,
                detail=message,
            )
        else:
            result.errors.append(message)
        return result
    except locking.LockError:
        raise
    except Exception as exc:
        result.status = "failed"
        message = _schema2_failure_text(exc, verbose=options.verbose)
        if project_manifest.schema_version == 3:
            _record_mcp_failure(
                result,
                mcp_plan,
                exc,
                dry_run=options.dry_run,
                detail=message,
            )
        else:
            result.errors.append(message)
        return result


def _record_mcp_failure(
    result: ProjectResult,
    plan: mcp_project.ProjectPlan | None,
    error: BaseException,
    *,
    detail: str,
    dry_run: bool,
) -> None:
    text = mcp_project.refused_report(plan, error, detail=detail, dry_run=dry_run)
    summary = []
    for line in text.splitlines():
        if line.startswith(("mcp ", "would: mcp ")):
            result.mcp_refusal_rows.append(line)
        else:
            summary.append(line)
    if summary:
        result.errors.append("\n".join(summary))


def _schema2_failure_text(exc: BaseException, *, verbose: bool = False) -> str:
    """Render a schema-2 install failure, sanitized with one remediation.

    Stable schema-2 source diagnostics render through the shared
    renderer; anything else keeps the existing boundary rendering.
    Only the schema-2 lane calls this; the v1 lane is untouched.
    """

    rendered = source_diagnostics.format_exception(exc)
    if rendered is not None:
        lines = [rendered]
        cause = exc.__cause__
        if (
            isinstance(exc, source_errors.SourceError)
            and exc.code == source_errors.CODE_SNAPSHOT_UNAVAILABLE
            and cause is not None
        ):
            lines.extend(_transport_cause_next_lines(cause))
        if verbose:
            chain = list(_failure_cause_chain(exc))
            if chain:
                lines.extend(_failure_cause_lines(chain))
        return "\n".join(lines)
    if isinstance(exc, source_transport.TransportError):
        rendered = source_diagnostics.format_transport_exception(exc)
        if rendered is not None:
            notes = [
                _sanitize_failure_secrets(note)
                for note in getattr(exc, "__notes__", ())
            ]
            lines = [rendered, *notes]
            if verbose:
                chain = list(_failure_cause_chain(exc))
                if chain:
                    lines.extend(_failure_cause_lines(chain))
            return "\n".join(lines)
    return failure_text(exc, verbose=verbose)


def _generation_after_gate_writes(
    config: GlobalConfig,
    probe: build_planner.GenerationProbe,
    expected: Mapping[str, str],
) -> dict[str, str]:
    current = _capture_generation(probe)
    csk_home = Path(os.path.abspath(config.path.parent))
    gate_owned = {
        str(csk_home / "audit"),
        str(csk_home / "cache" / "registry"),
        str(csk_home / "state" / "registry"),
    }
    changed_inputs = sorted(
        key
        for key in set(expected) | set(current)
        if expected.get(key) != current.get(key) and key not in gate_owned
    )
    if changed_inputs:
        raise _concurrent_state_change(
            "shared planning input changed while trust gates were running: "
            + ", ".join(terminal_text(path) for path in changed_inputs)
        )
    return current


def _recover_source_plan(
    home: Path,
    project_root: Path,
    declaration: manifest.ProjectManifest,
    guard: locking.ManagerHomeLock,
) -> None:
    """Revalidate a project declaration under its home lock before a source write."""
    guard.assert_held()
    if transactions.TransactionEngine(home).first_pending_transaction() is not None:
        _transaction_engine(home).recover(guard)
        # Replay may restore either the declaration or the ignore policy itself.
        raise _concurrent_state_change("project state changed during transaction recovery")
    if manifest.load_manifest(project_root) != declaration:
        raise _concurrent_state_change("project declaration changed during recovery")


def _publish_empty_dispatch_scope(
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    result: ProjectResult,
    *,
    source_declaration: manifest.ProjectManifest | None = None,
) -> None:
    """Publish an empty dispatch scope for a registered-but-skipped project.

    Every registration path creates the scope boundary: a configured
    project the install skips still selects the global fallback (or
    reports unavailable) from inside its root, never an enclosing
    project's set. A root that cannot be stated gets a message, not an
    error; any other publication failure is recorded on the result.
    Lock failures propagate as coordination outcomes, like the commit
    phase. Dry runs and non-POSIX platforms publish nothing.
    """
    if options.dry_run or not dispatch.publish_supported():
        return
    try:
        canonical = dispatch.canonical_root_for_project(project.path)
    except OSError as exc:
        result.messages.append(
            f"{terminal_text(project.alias)}: dispatch scope not published: {exc}"
        )
        return
    try:
        os.stat(canonical)
    except OSError:
        result.messages.append(
            f"{terminal_text(project.alias)}: dispatch scope not published: project root "
            f"{terminal_text(canonical)} cannot be stated"
        )
        return
    try:
        with locking.ManagerHomeLock(config.path.parent) as guard:
            if source_declaration is not None:
                _recover_source_plan(config.path.parent, project.path, source_declaration, guard)
            # A skipped project cannot install, so the migration remedy
            # could never run: always a plain boundary, never a tombstone.
            _generation, warnings = dispatch.publish_empty_scope(
                config.path.parent,
                canonical_root=canonical,
                project_alias=project.project_alias or project.alias,
                checkout_alias=project.checkout_alias,
                detect_legacy=False,
            )
    except locking.LockError:
        raise
    except (dispatch.DispatchPublishError, OSError) as exc:
        result.errors.append(f"{project.alias}: dispatch scope failed: {exc}")
        return
    result.messages.extend(f"{project.alias}: {warning}" for warning in warnings)


def _install_project_once(
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    *,
    fetched_repos: set[Path],
    operator_search_path: build_toolchain.OperatorSearchPath | None,
    operator_ssh_credentials: git_admission.OperatorSSHCredentials | None = None,
    operator_https_token: OperatorHTTPSToken | None = None,
    generation_probe: build_planner.GenerationProbe | None,
    expected_generation: Mapping[str, str] | None,
    spelling_guard: canonical_urls.SpellingGuard | None = None,
) -> ProjectResult:
    result = ProjectResult(alias=project.alias, path=project.path, status="ok")
    try:
        build_repository_pipeline._PASS_STATE.require_idle()
        try:
            project_manifest = manifest.load_manifest(project.path)
        except source_errors.SourceError as exc:
            # Only the schema-2 parser raises SourceError, so this is a
            # source diagnostic by construction; v1 loads raise
            # ManifestError and keep the boundary rendering below.
            result.status = "failed"
            result.errors.append(
                _schema2_failure_text(exc, verbose=options.verbose)
            )
            return result
        if project_manifest is None:
            result.status = "skipped"
            result.messages.append(f"{terminal_text(project.alias)}: Skillfile.json not found; skipped")
            _publish_empty_dispatch_scope(config, project, options, result)
            return result

        if project_manifest.schema_version in (2, 3):
            # Resolve journals before any ignore repair, skip or ownership scan.
            # Only recovery may consume prepared sidecars.
            recovery = transactions.TransactionEngine(config.path.parent)
            try:
                if options.dry_run:
                    recovery.check_recovery_for_plan()
                elif recovery.first_pending_transaction() is not None:
                    with locking.ManagerHomeLock(config.path.parent) as recovery_lock:
                        _recover_source_plan(config.path.parent, project.path, project_manifest, recovery_lock)
            except transactions.TransactionError as exc:
                result.status = "failed"
                message = _schema2_failure_text(exc, verbose=options.verbose)
                if project_manifest.schema_version == 3:
                    _record_mcp_failure(result, None, exc, dry_run=options.dry_run, detail=message)
                else:
                    result.errors.append(message)
                return result

        agents = project_manifest.agents or project.agents or config.default_agents
        expected_ignore = adapters.required_gitignore_entries(agents)
        ignore_mode = gitignore_gate.effective_mode(project.path, project_manifest.ignore_mode)
        if ignore_mode == "exclude":
            expected_ignore.append(dev_substitutions.DEV_MANIFEST_NAME)
        if options.fix_gitignore and ignore_mode == "exclude":
            result.messages.append("--fix-gitignore: no-op in exclude mode; .gitignore is unchanged")
        try:
            if project_manifest.schema_version != 3:
                if ignore_mode == "exclude" and (options.dry_run or project_manifest.schema_version == 2):
                    proposed = gitignore_gate.plan_ignored(project.path, expected_ignore, fix=True, mode=ignore_mode)
                    with tempfile.TemporaryDirectory(prefix=".csk-ignore-") as temporary:
                        gitignore_gate.verify_planned_ignored(project.path, expected_ignore, proposed, Path(temporary), mode=ignore_mode)
                elif project_manifest.schema_version == 2 and options.fix_gitignore and not options.dry_run:
                    # A different project can leave a journal after the initial clean scan.
                    with locking.ManagerHomeLock(config.path.parent) as recovery_lock:
                        _recover_source_plan(config.path.parent, project.path, project_manifest, recovery_lock)
                        gitignore_gate.ensure_ignored(project.path, expected_ignore, fix=True, mode=ignore_mode)
                else:
                    gitignore_gate.ensure_ignored(
                        project.path, expected_ignore,
                        fix=ignore_mode == "exclude" or (options.fix_gitignore and not options.dry_run), mode=ignore_mode,
                    )
        except gitignore_gate.GitignoreError as exc:
            if ignore_mode == "exclude":
                result.status = "failed"
                result.errors.append(f"{project.alias}: {exc.code}: {exc}")
                return result
            result.status = "skipped"
            result.messages.append(f"{terminal_text(project.alias)}: {terminal_text(exc.code)}: {exc}; skipped")
            _publish_empty_dispatch_scope(
                config, project, options, result,
                source_declaration=project_manifest if project_manifest.schema_version == 2 else None,
            )
            return result

        if project_manifest.schema_version in (2, 3):
            schema2_result = _install_schema2_once(
                config,
                project,
                options,
                project_manifest,
                operator_search_path=operator_search_path,
                operator_ssh_credentials=operator_ssh_credentials,
                operator_https_token=operator_https_token,
            )
            schema2_result.messages[:0] = result.messages
            return schema2_result

        dev_manifest = dev_substitutions.load_manifest(project.path)
        substitutions = dev_manifest.substitutions
        if substitutions or dev_manifest.build_repository_substitutions:
            if config.audit.enabled and config.audit.mode == "strict":
                raise InstallError(
                    f"Dev substitutions are active in {terminal_text(dev_substitutions.DEV_MANIFEST_NAME)}; "
                    "strict audit refuses substituted installs"
                )
            try:
                # The full exclude plan already includes the dev manifest.
                if ignore_mode != "exclude":
                    gitignore_gate.ensure_ignored(
                        project.path, [dev_substitutions.DEV_MANIFEST_NAME],
                        fix=options.fix_gitignore and not options.dry_run, mode=ignore_mode,
                    )
            except gitignore_gate.GitignoreError as exc:
                result.status = "skipped"
                result.messages.append(f"{terminal_text(project.alias)}: {exc}; skipped")
                _publish_empty_dispatch_scope(config, project, options, result)
                return result
            for substitution in substitutions.values():
                if substitution.git is not None:
                    git_ops.validate_git_url(substitution.git)
                result.messages.append(
                    f"{terminal_text(project.alias)}: SUBSTITUTION {terminal_text(substitution.name)} -> {substitution.describe()}"
                )
            for skill_name in sorted(dev_manifest.build_repository_substitutions):
                for repository_name, repository_substitution in sorted(
                    dev_manifest.build_repository_substitutions[skill_name].items()
                ):
                    selected = (
                        f"path {repository_substitution.path}"
                        if repository_substitution.path is not None
                        else f"git {repository_substitution.git} "
                        f"{repository_substitution.ref_kind} {repository_substitution.ref_value}"
                    )
                    result.messages.append(
                        f"{terminal_text(project.alias)}: BUILD REPOSITORY SUBSTITUTION "
                        f"{terminal_text(skill_name)}.{terminal_text(repository_name)} -> {terminal_text(selected)}"
                    )

        try:
            hybrid_decls = hybrid.load_hybrid_decls(config.path.parent)
        except hybrid.HybridError as exc:
            raise InstallError(str(exc)) from exc
        aliases = tuple(
            value
            for value in (project.alias, project.project_alias, project_manifest.project_alias)
            if value
        )
        applicable = [
            item
            for item in hybrid_decls
            if hybrid.applies_to_project(item, aliases=aliases, project_path=project.path)
        ]
        project_declared = {decl.name for decl in project_manifest.skills}
        for shadowed in sorted(item.decl.name for item in applicable if item.decl.name in project_declared):
            result.messages.append(
                f"{terminal_text(project.alias)}: hybrid skill {terminal_text(shadowed)} is shadowed by the project declaration"
            )
        hybrid_direct = [item.decl for item in applicable if item.decl.name not in project_declared]
        effective_manifest = (
            replace(project_manifest, skills=list(project_manifest.skills) + hybrid_direct)
            if hybrid_direct
            else project_manifest
        )

        effective_locale = project_manifest.locale or config.preferred_locale
        if spelling_guard is not None:
            spelling_guard.enter_root(
                canonical_urls.project_root_id(project.path), f"project {project.alias}", project.alias,
            )
        with ExitStack() as stack:
            fetched_before = set(fetched_repos)
            nodes = closure.build_closure(
                config,
                effective_manifest,
                substitutions,
                use_cache=not options.dry_run,
                fetch_existing=options.fetch,
                fetched_repos=fetched_repos,
                stack=stack,
                declaration_bases={
                    decl.name: hybrid.hybrid_root(config.path.parent) for decl in hybrid_direct
                },
                spelling_guard=spelling_guard,
            )
            if options.fetch:
                for repo in sorted(fetched_repos - fetched_before):
                    result.messages.append(f"{terminal_text(project.alias)}: fetched {terminal_text(repo.name)}")
            hybrid_store_names = _hybrid_store_names(nodes, project_declared)
            plans = [
                SkillPlan(decl=node.decl, resolved=node.resolved, repo=node.repo, snapshot=node.snapshot, spec=node.spec)
                for node in nodes
            ]
            validation_issues = _validate_skills(plans, effective_locale)
            result.messages.extend(_skill_validation_warnings(project.alias, validation_issues))
            _check_skill_validation_errors(validation_issues)
            build_providers = _freeze_build_providers(nodes, stack)
            closure.detect_active_command_collisions(nodes)
            build_planner.detect_command_collisions(
                build_providers,
                occupied=_active_script_owners(nodes),
            )
            _check_dependencies(plans)
            mcp_found, mcp_warnings = _check_mcp_servers(plans, project.path, agents, alias=project.alias)
            result.messages.extend(mcp_warnings)
            result.messages.extend(_migration_warnings(project.alias, plans))
            audit_gate = audit_pipeline.gate_plans(plans, config, scope=project.alias, record=not options.dry_run)
            result.messages.extend(audit_gate.warnings)
            if audit_gate.blocked:
                raise InstallError("; ".join(audit_gate.errors))
            registry_attest = _check_audit_registries(
                plans,
                config,
                result,
                alias=project.alias,
                read_only=options.dry_run,
            )
            if not options.dry_run and (
                config.audit.enabled or config.trusted_registries()
            ):
                if generation_probe is None or expected_generation is None:
                    raise AssertionError(
                        "trust gate planning requires generation state"
                    )
                expected_generation = _generation_after_gate_writes(
                    config,
                    generation_probe,
                    expected_generation,
                )
            marker_roots = {project.path / ".agents" / "skills": [
                plan for plan in plans if plan.decl.name not in hybrid_store_names
            ]}
            if hybrid_store_names:
                marker_roots[hybrid.hybrid_skills_root(config.path.parent)] = [
                    plan for plan in plans if plan.decl.name in hybrid_store_names
                ]
            for marker_root, scope_plans in marker_roots.items():
                if options.strict_tags:
                    _check_moved_tags_strict(marker_root, scope_plans)
                else:
                    result.messages.extend(_moved_tag_warnings(marker_root, scope_plans))

            if operator_search_path is None:
                raise AssertionError("build planning requires an operator search path")
            if generation_probe is None or expected_generation is None:
                raise AssertionError("project build planning requires generation state")
            cache_backend = build_cache.cache_for_manager_home(
                config.path.parent
            )
            result.builds.extend(
                build_planner.plan_builds(
                    build_providers,
                    manager_home=config.path.parent,
                    allow_toolchain_download=not options.dry_run,
                    operator_search_path=operator_search_path,
                    go_future_families=config_module.resolve_go_future_families(
                        config.builds
                    ),
                    forbidden_roots=(
                        project.path,
                        config.skills_root,
                        *(node.repo for node in nodes),
                    ),
                    cache_backend=cache_backend,
                    generation_probe=generation_probe,
                    expected_generation=expected_generation,
                    max_generation_attempts=1,
                )
            )
            external_published, external_messages = _publish_external_builds(
                config,
                project_root=project.path,
                nodes=nodes,
                substitutions=dev_manifest,
                operator_search_path=operator_search_path,
                ssh_credentials=operator_ssh_credentials,
                https_token=operator_https_token,
                interactive=options.interactive and not options.dry_run,
                stack=stack,
                dry_run=options.dry_run,
                marker_roots=(
                    project.path / ".agents" / "skills",
                    hybrid.hybrid_skills_root(config.path.parent),
                ),
            )
            result.messages.extend(external_messages)
            if options.dry_run:
                for build in result.builds:
                    payload = json.dumps(
                        build.to_json(),
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    result.messages.append(
                        f"{terminal_text(project.alias)}: build {terminal_text(payload)}"
                    )
                for node in nodes:
                    result.messages.append(f"{terminal_text(project.alias)}: {_node_summary(node)} (planned)")
                result.messages.append(f"{terminal_text(project.alias)}: dry-run; no files modified")
                return result

            (
                materialization_targets,
                adapter_targets,
            ) = _materialization_targets(
                config,
                project,
                nodes,
                hybrid_decls,
                hybrid_store_names,
                agents,
            )
            target_preimages = _capture_target_preimages(
                materialization_targets, home=config.path.parent
            )
            private_builds = _build_private_misses(
                config,
                nodes,
                build_providers,
                tuple(result.builds),
                operator_search_path,
                cache_backend,
                stack,
                operation_roots=(project.path,),
            )

            with locking.ManagerHomeLock(config.path.parent) as home_lock:
                engine = _transaction_engine(config.path.parent)
                engine.recover(home_lock)
                _assert_generation_current(
                    generation_probe,
                    expected_generation,
                )
                _assert_target_preimages_current(
                    materialization_targets,
                    target_preimages,
                )
                _revalidate_closure(nodes, build_providers)
                published = _publish_planned_builds(
                    config.path.parent,
                    tuple(result.builds),
                    private_builds,
                    cache_backend,
                    home_lock,
                )
                for provider, commands in external_published.items():
                    published.setdefault(provider, {}).update(commands)
                messages = _commit_materialization(
                    config,
                    project,
                    options,
                    nodes=nodes,
                    hybrid_decls=hybrid_decls,
                    hybrid_store_names=hybrid_store_names,
                    agents=agents,
                    effective_locale=effective_locale,
                    mcp_found=mcp_found,
                    registry_attest=registry_attest,
                    published_builds=published,
                    materialization_targets=materialization_targets,
                    adapter_targets=adapter_targets,
                    target_preimages=target_preimages,
                    expected_generation=expected_generation,
                    engine=engine,
                    home_lock=home_lock,
                )
            result.messages.extend(messages)
            project_bin = project.path / ".agents" / "bin"
            if _active_command_names(nodes) and not _directory_is_on_path(
                project_bin
            ):
                result.messages.append(
                    f"{terminal_text(project.alias)}: commands are installed in {terminal_text(project_bin)}, which is not on PATH; "
                    "agent skills resolve that directory directly. For optional bare commands in an interactive "
                    "shell, run 'csk shell-init --install' once and source the printed hook from your profile"
                )
            return result
    except build_planner.BuildPlanningError as exc:
        if exc.code == "concurrent_state_change":
            raise
        result.status = "failed"
        result.errors.append(failure_text(exc, verbose=options.verbose))
        return result
    except locking.LockError:
        # Lock failures are process-coordination outcomes.  Preserve them for
        # the CLI boundary so callers receive EXIT_LOCK instead of a generic
        # per-project failure after the home lock moved into the commit phase.
        raise
    except Exception as exc:  # noqa: BLE001 - project boundary reports stable failures
        result.status = "failed"
        result.errors.append(failure_text(exc, verbose=options.verbose))
        return result


def _hybrid_store_names(nodes: list[closure.ClosureNode], project_declared: set[str]) -> set[str]:
    """Names materialized in the hybrid store: unreachable from project declarations."""
    by_name = {node.name: node for node in nodes}
    reachable: set[str] = set()
    stack = [name for name in project_declared if name in by_name]
    while stack:
        current = stack.pop()
        if current in reachable:
            continue
        reachable.add(current)
        for requirement in by_name[current].spec.requirements.values():
            if requirement.name in by_name and requirement.name not in reachable:
                stack.append(requirement.name)
    return set(by_name) - reachable


def _directory_is_on_path(directory: Path, *, path_value: str | None = None) -> bool:
    expected = os.path.normcase(os.path.abspath(directory))
    value = os.environ.get("PATH", "") if path_value is None else path_value
    return any(
        os.path.normcase(os.path.abspath(Path(entry).expanduser())) == expected
        for entry in value.split(os.pathsep)
        if entry
    )


def _node_summary(node: closure.ClosureNode) -> str:
    active = ",".join(sorted(node.active_commands()))
    consumers_label = ",".join(node.consumers())
    summary = (
        f"{terminal_text(node.name)} {terminal_text(node.resolved.kind)} {terminal_text(node.resolved.ref)} {terminal_text(node.resolved.commit[:7])} "
        f"context={terminal_text('yes' if node.context_active else 'no')} commands=[{terminal_text(active)}] via={terminal_text(consumers_label)}"
    )
    if node.substituted:
        summary += f" SUBSTITUTED ({terminal_text(node.substituted)})"
    return summary


def _freeze_build_providers(
    nodes: list[closure.ClosureNode],
    stack: ExitStack,
) -> tuple[build_planner.BuildProvider, ...]:
    providers: list[build_planner.BuildProvider] = []
    for node in nodes:
        active = _active_local_build_command_names(node)
        if not active:
            continue
        frozen = stack.enter_context(
            build_source.freeze_snapshot(node.snapshot)
        )
        providers.append(
            build_planner.provider_from_spec(
                node.name,
                frozen,
                node.spec,
                active_commands=active,
            )
        )
    return tuple(providers)


def _active_build_command_names(node: closure.ClosureNode) -> set[str]:
    return node.active_build_commands()


def _active_local_build_command_names(node: closure.ClosureNode) -> set[str]:
    return {
        name
        for name in _active_build_command_names(node)
        if node.spec.commands[name].driver == build_metadata.GO_V1_DRIVER
    }


def _active_external_build_command_names(node: closure.ClosureNode) -> set[str]:
    return {
        name
        for name in _active_build_command_names(node)
        if node.spec.commands[name].driver
        == build_repository_model.GO_REPOSITORY_V1_DRIVER
    }


def _operator_program(
    name: str, operator_search_path: build_toolchain.OperatorSearchPath
) -> Path:
    try:
        return Path(resolve_tool(name, search_path=os.pathsep.join(operator_search_path.entries)))
    except FileNotFoundError as exc:
        raise InstallError(f"operator-provided {terminal_text(name)} is unavailable") from exc


def _external_git_tool(
    operator_search_path: build_toolchain.OperatorSearchPath,
    *,
    require_ssh: bool,
    ssh_credentials: git_admission.OperatorSSHCredentials | None = None,
    https_credentials: git_admission.OperatorHTTPSCredentials | None = None,
    https_trust: tuple[str, ...] | None = None,
    timeout_seconds: float = 10.0,
    deadline: float | None = None,
) -> git_admission.GitTool:
    https_trust = (git_admission.https_trust_args() if https_trust is None
                   else git_admission.check_https_trust_args(https_trust))

    def remaining_timeout() -> float:
        remaining = timeout_seconds
        if deadline is not None:
            remaining = min(remaining, deadline - time.monotonic())
        if remaining <= 0:
            raise git_admission.GitAdmissionError(
                git_admission.SOURCE_UNAVAILABLE,
                "operator-provided Git identity probe deadline expired",
                failure_class="timeout",
            )
        return remaining

    if timeout_seconds <= 0 or (
        deadline is not None and deadline - time.monotonic() <= 0
    ):
        raise git_admission.GitAdmissionError(
            git_admission.SOURCE_UNAVAILABLE,
            "operator-provided Git identity probe deadline expired",
            failure_class="timeout",
        )
    executable = _operator_program("git", operator_search_path)
    from . import git_trust

    try:
        with git_trust.private_git_trust(https_trust) as trust:
            environment = trust.environment(os.environ)
            version = subprocess.run(
                git_trust.pinned_command((os.fspath(executable), "--version"), environment),
                check=True,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=remaining_timeout(),
            ).stdout.decode("ascii", "strict").strip()
            exec_path = Path(
                subprocess.run(
                    git_trust.pinned_command((os.fspath(executable), "--exec-path"), environment),
                    check=True,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=remaining_timeout(),
                ).stdout.decode("utf-8", "strict").strip()
            ).resolve(strict=True)
    except git_trust.GitTrustError as exc:
        raise git_admission.GitAdmissionError(exc.code, exc.detail, failure_class="integrity") from exc
    except subprocess.TimeoutExpired as exc:
        raise git_admission.GitAdmissionError(
            git_admission.SOURCE_UNAVAILABLE,
            "operator-provided Git identity probe timed out",
            failure_class="timeout",
        ) from exc
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise InstallError("operator-provided Git identity cannot be frozen") from exc
    ssh = _operator_program("ssh", operator_search_path) if require_ssh else None
    # Public HTTPS never invokes askpass. If authentication is requested,
    # Python exits without yielding a credential rather than consulting a
    # repository-selected helper. SSH is likewise the frozen operator binary;
    # package data never supplies a wrapper or its options, and the identity
    # material comes only from the operator surface captured at process entry.
    return git_admission.GitTool(
        executable=executable,
        exec_path=exec_path,
        allowed_versions=(version,),
        askpass=Path(sys.executable).resolve(strict=True),
        ssh=ssh,
        ssh_credentials=ssh_credentials,
        https_credentials=https_credentials,
        https_trust_args=https_trust,
    )


def _external_static_audit(subject: build_repository_pipeline.AuditSubject) -> None:
    # The build session denies dependency helpers/generators. Apply its inert
    # vendor policy while the scanner still owns the real, unsanitized path.
    findings = audit_detectors.detect_snapshot(
        subject.snapshot_root, CapabilityManifest.implicit_none(), inert_vendor_text=True,
    )
    blocked = [
        finding
        for finding in findings
        if finding.severity in {Severity.HIGH, Severity.CRITICAL}
    ]
    if blocked:
        raise InstallError(
            "external repository static audit blocked: "
            + terminal_text(", ".join(sorted({finding.id for finding in blocked})))
        )


def _existing_external_snapshot_key(
    marker_roots: tuple[Path, ...],
    provider: str,
    command: str,
) -> str | None:
    for root in marker_roots:
        path = root / provider / ".csk-install.json"
        try:
            marker = install_marker.read_install_marker(protocol_json.read_bytes(path))
        except (OSError, install_marker.InstallMarkerError):
            continue
        if not isinstance(
            marker,
            (install_marker.InstallMarkerV3, install_marker.InstallMarkerV4),
        ):
            continue
        build = marker.builds.get(command)
        if (
            build is None
            or build.driver != build_repository_model.GO_REPOSITORY_V1_DRIVER
            or build.effective_identity is None
            or build.object_format is None
            or build.commit is None
            or build.build_source is None
        ):
            continue
        return build_repository_pipeline.snapshot_key(
            build_repository_pipeline.EffectiveState(
                identity_kind=build.effective_identity.kind,
                identity=build.effective_identity.value,
                transport=None,
                object_format=build.object_format,
                commit=build.commit,
                substituted=bool(build.substituted),
            ),
            build.build_source.content_sha256,
        )
    return None


def _external_effective_state(
    project_identity: str,
    repository: build_repository_model.BuildRepository,
    substitution: dev_substitutions.BuildRepositorySubstitution | None,
) -> build_repository_pipeline.EffectiveState:
    if substitution is None:
        return build_repository_pipeline.EffectiveState(
            "network-git",
            repository.identity,
            repository.transport,
            repository.locked_commit.object_format,
            repository.locked_commit.hex,
        )
    if substitution.path is not None:
        assert substitution.selector is not None
        return build_repository_pipeline.EffectiveState(
            "operator-local-git",
            substitution.effective_identity(project_identity),
            None,
            repository.locked_commit.object_format,
            repository.locked_commit.hex,
            True,
            build_repository_pipeline.SubstitutionState("local-path"),
        )
    assert substitution.identity is not None and substitution.transport is not None
    assert substitution.ref_kind is not None and substitution.ref_value is not None
    commit = (
        substitution.ref_value
        if substitution.ref_kind == "revision"
        else repository.locked_commit.hex
    )
    return build_repository_pipeline.EffectiveState(
        "network-git",
        substitution.identity,
        substitution.transport,
        repository.locked_commit.object_format,
        commit,
        True,
        build_repository_pipeline.SubstitutionState(
            "network-git", substitution.ref_kind, substitution.ref_value
        ),
    )


def _rule_credentials(
    rule: build_ssh_module.BuildSSHRule,
    canonical_identity: str,
) -> git_admission.OperatorSSHCredentials:
    """Materialize one configured scope into validated operator credentials."""

    try:
        return git_admission.capture_operator_ssh_credentials(
            identity=(
                os.fspath(Path(rule.identity).expanduser())
                if rule.identity
                else None
            ),
            agent=rule.agent,
            known_hosts=(
                os.fspath(Path(rule.known_hosts).expanduser())
                if rule.known_hosts
                else None
            ),
        )
    except git_admission.GitAdmissionError as exc:
        raise InstallError(
            f"build_ssh scope {terminal_text(rule.scope)!r} selected for {terminal_text(canonical_identity)}: {terminal_text(exc)}"
        ) from exc


def _prompt_build_ssh_rule(
    skill_name: str,
    command: str,
    canonical_identity: str,
) -> tuple[build_ssh_module.BuildSSHRule | None, bool]:
    """Ask the operator for credentials for one unmatched SSH build repository.

    Returns (rule, persist). The rule is None when the operator declines; the
    caller then fails closed with the non-interactive remedy. Nothing is
    persisted without the explicit scope choice.
    """

    namespace = build_ssh_module.default_scope(canonical_identity)
    host = canonical_identity.split("/")[0]
    print(
        f"Skill {terminal_text(skill_name)!r} builds {terminal_text(command)!r} from the private SSH repository\n"
        f"  {terminal_text(canonical_identity)}\n"
        "No build-SSH credentials are configured for this scope."
    )
    candidates = build_ssh_module.discover_candidates()
    options: list[tuple[str, str | None, str | None]] = []
    if candidates.agent_socket is not None and candidates.public_keys:
        first = candidates.public_keys[0]
        loaded = (
            f" ({candidates.agent_key_count} keys loaded)"
            if candidates.agent_key_count is not None
            else ""
        )
        options.append(
            (f"ssh-agent{loaded} + pin {first}", "auto", first)
        )
    if candidates.agent_socket is not None:
        loaded = (
            f" ({candidates.agent_key_count} keys loaded)"
            if candidates.agent_key_count is not None
            else ""
        )
        options.append((f"ssh-agent{loaded}, no pin", "auto", None))
    for pub in candidates.public_keys[:5]:
        private = build_ssh_module._private_identity_candidate(pub)
        if private is not None:
            options.append((private, None, private))
    options.append(("enter a path manually", None, "__manual__"))
    print("Detected candidates:")
    for index, (label, _, _) in enumerate(options, start=1):
        marker = "   <- default" if index == 1 and len(options) > 1 else ""
        print(f"  [{index}] {terminal_text(label)}{terminal_text(marker)}")
    choice_raw = input(f"Select [1-{len(options)}, empty=1, n=abort]: ").strip().lower()
    if choice_raw in {"n", "no"}:
        return None, False
    try:
        choice = int(choice_raw) if choice_raw else 1
        label, agent, identity = options[choice - 1]
    except (ValueError, IndexError):
        print("Rejected: not a listed candidate")
        return None, False
    if identity == "__manual__":
        identity_raw = input(
            "Identity file (a .pub pins which agent key is offered; empty for none): "
        ).strip()
        identity = identity_raw or None
        if agent is None and identity is None:
            agent_answer = input(
                ("Use your ssh-agent (standard Windows pipe)? [Y/n] " if sys.platform == "win32" else "Use your ssh-agent (SSH_AUTH_SOCK)? [Y/n] ")
            ).strip().lower()
            agent = "auto" if agent_answer in {"", "y", "yes"} else None
    if agent is None and identity is None:
        return None, False
    scope_answer = input(
        "Persist to config for future installs?\n"
        f"  [1] {terminal_text(namespace)}   (default)\n"
        f"  [2] {terminal_text(host)}\n"
        "  [3] this run only\n"
        "  or type a custom scope: "
    ).strip()
    persist = True
    if scope_answer in {"", "1"}:
        scope = namespace
    elif scope_answer == "2":
        scope = host
    elif scope_answer == "3":
        scope, persist = namespace, False
    else:
        scope = scope_answer
    try:
        build_ssh_module.validate_scope(scope)
        rule = build_ssh_module.BuildSSHRule(
            scope=scope, agent=agent, identity=identity, known_hosts=None
        )
        if not build_ssh_module.match((rule,), canonical_identity):
            raise build_ssh_module.BuildSSHError(
                f"scope {scope!r} does not cover {canonical_identity}"
            )
    except build_ssh_module.BuildSSHError as exc:
        print(f"Rejected: {terminal_text(exc)}")
        return None, False
    return rule, persist


def _resolve_build_ssh_credentials(
    config: GlobalConfig,
    selected: list[tuple[closure.ClosureNode, str]],
    substitutions: dev_substitutions.DevManifest,
    *,
    run_wide: git_admission.OperatorSSHCredentials | None,
    interactive: bool,
    messages: list[str],
    dry_run: bool,
) -> dict[tuple[str, str], git_admission.OperatorSSHCredentials | None]:
    """Select operator SSH credentials for every external build repository.

    Precedence: an explicit run-wide selection (flags or CSK_BUILD_SSH_*)
    covers every repository; otherwise the longest matching ``build_ssh``
    config scope covers its repositories; an interactive terminal may fill a
    gap on the spot; anything still unselected fails closed with the exact
    command that would fix it. Package data never reaches this choice: the
    match key is the canonical identity the manifest is already locked to.
    """

    run_selected = run_wide if run_wide is not None and run_wide.selected else None
    rules = config.build_ssh
    persisted: list[build_ssh_module.BuildSSHRule] = []
    selection: dict[
        tuple[str, str], git_admission.OperatorSSHCredentials | None
    ] = {}
    missing: list[tuple[str, str, str]] = []
    for node, name in selected:
        key = (node.name, name)
        command = node.spec.commands[name]
        repository = node.spec.build_repositories[command.repository or ""]
        substitution = substitutions.build_repository_substitution(
            node.name, repository.name
        )
        if substitution is not None and substitution.path is not None:
            selection[key] = None
            continue
        git = repository.git if substitution is None else substitution.git
        assert git is not None
        source = build_repository_model.parse_repository_source(git)
        if source.transport != "ssh":
            selection[key] = None
            continue
        if run_selected is not None:
            selection[key] = run_selected
            if dry_run:
                messages.append(
                    f"external build ssh: {terminal_text(source.identity)} <- operator flags/env"
                )
            continue
        rule = build_ssh_module.match(rules, source.identity)
        if rule is None and interactive:
            rule, persist = _prompt_build_ssh_rule(node.name, name, source.identity)
            if rule is not None:
                rules = rules + (rule,)
                if persist:
                    persisted.append(rule)
        if rule is None:
            missing.append((node.name, name, source.identity))
            continue
        selection[key] = _rule_credentials(rule, source.identity)
        if dry_run:
            messages.append(
                f"external build ssh: {terminal_text(source.identity)} <- config scope {terminal_text(rule.scope)!r}"
            )
    if persisted:
        # ``rules`` also carries this run's "this run only" answers; only the
        # rules the operator explicitly marked persist may reach the config.
        config_module.save_config(
            replace(config, build_ssh=config.build_ssh + tuple(persisted))
        )
        for rule in persisted:
            messages.append(
                f"build_ssh scope {terminal_text(rule.scope)!r} saved to {terminal_text(config.path)}"
            )
    if missing:
        lines = [
            f"{git_admission.SSH_CREDENTIAL_MISSING}: "
            "external build repositories need SSH credentials:",
        ]
        for skill_name, name, identity in missing:
            lines.append(f"  {terminal_text(identity)} (command {terminal_text(name)!r} of skill {terminal_text(skill_name)!r})")
        first = missing[0][2]
        scope = build_ssh_module.default_scope(first)
        commands = build_ssh_module.candidate_commands(
            scope, build_ssh_module.discover_candidates()
        )
        if commands:
            lines.append("select credentials with one of:")
            lines.extend(f"  {command}" for command in commands)
        else:
            lines.append(
                "select credentials with: csk config build-ssh add "
                f"{shell_word(scope)} --agent auto --identity ~/.ssh/<key>.pub"
            )
        lines.append(
            "or pass --build-ssh-agent/--build-ssh-identity, "
            "or set CSK_BUILD_SSH_AGENT/CSK_BUILD_SSH_IDENTITY"
        )
        raise InstallError("\n".join(lines))
    return selection


def _operator_git_path(
    operator_search_path: "build_toolchain.OperatorSearchPath | None",
) -> str | None:
    """The operator Git the manager already trusts, as an absolute path."""

    if operator_search_path is None:
        return None
    try:
        return os.fspath(_operator_program("git", operator_search_path))
    except InstallError:
        return None


def _https_rule_credentials(
    rule: build_https_module.BuildHTTPSRule,
    canonical_identity: str,
    git_executable: str | None = None,
    *,
    resolved_host: str | None = None,
) -> git_admission.OperatorHTTPSCredentials:
    """Resolve one configured scope into a concrete secret, fail closed.

    Reading the operator's credential helper is manager work: it happens here,
    before the fetch, at the operator's own HOME and PATH.  The broker then
    only answers with what it was handed, which is why every platform Git
    supports works the same way.
    """

    host = canonical_identity.split("/", 1)[0] if resolved_host is None else resolved_host
    home = build_https_module.resolve_operator_home()
    if rule.token_env is not None:
        value = os.environ.get(rule.token_env)
        if not value:
            raise InstallError(
                f"{terminal_text(git_admission.CREDENTIAL_POLICY_INVALID)}: the environment "
                f"variable configured for build_https scope {terminal_text(rule.scope)!r} is "
                "not set"
            )
        return git_admission.OperatorHTTPSCredentials(
            scope=rule.scope,
            host=host,
            source="env",
            username=rule.username,
            token_value=value,
        )
    if rule.token == "keyring":
        token = build_https_module.read_namespaced_token(
            rule.scope, host, git_executable, home
        )
        if not token:
            raise InstallError(
                f"{terminal_text(git_admission.CREDENTIAL_POLICY_INVALID)}: build_https scope "
                f"{terminal_text(rule.scope)!r} selects a stored token, but none is saved; run: "
                f"csk config build-https login {terminal_text(rule.scope)}"
            )
        return git_admission.OperatorHTTPSCredentials(
            scope=rule.scope,
            host=host,
            source="keyring",
            username=rule.username,
            token_value=token,
        )
    material = build_https_module.read_host_credentials(host, git_executable, home)
    if material is None:
        raise InstallError(
            f"{terminal_text(git_admission.CREDENTIAL_POLICY_INVALID)}: build_https scope "
            f"{terminal_text(rule.scope)!r} selects your Git credentials, but no helper holds "
            f"one for {terminal_text(host)!r}; clone once over HTTPS, or run: "
            f"csk config build-https login {terminal_text(rule.scope)}"
        )
    username, token = material
    return git_admission.OperatorHTTPSCredentials(
        scope=rule.scope,
        host=host,
        source="git-credentials",
        username=username,
        token_value=token,
    )


def _is_legacy_transport_plan(plan: source_transport.AttemptPlan) -> bool:
    """True when the plan is a legacy declared endpoint with no policy entry.

    The policy resolver yields exactly one shape without an entry: a single
    endpoint whose authentication is ``None``.  Policy entries always carry a
    validated opaque provider name, so this predicate never matches them.
    Legacy plans keep the released lane policy byte-identically, including
    its pre-acquisition credential errors; named plans resolve per attempt
    inside the classified boundary.
    """

    return (
        len(plan.endpoints) == 1 and plan.endpoints[0].authentication is None
    )


def _endpoint_provider_identity_refusal() -> git_admission.GitAdmissionError:
    """Return a safe refusal for an unconfigured named endpoint provider.

    ``source-policy.json`` carries only an opaque provider name.  The existing
    operator mechanism proves that name is usable by the matching
    transport-scoped selection below; it must never become a path, command,
    or user-facing credential reference.  Keep the diagnostic deliberately
    generic because the policy value is package-adjacent input.
    """

    return git_admission.GitAdmissionError(
        git_admission.IDENTITY_INVALID,
        "endpoint authentication provider is not configured for this transport",
        failure_class="identity",
    )


def _endpoint_provider_unavailable() -> git_admission.GitAdmissionError:
    """Return the positive auth-unavailable class without broker detail."""

    return git_admission.GitAdmissionError(
        git_admission.CREDENTIAL_POLICY_INVALID,
        "operator authentication material is unavailable",
        failure_class="auth-unavailable",
    )


def _endpoint_ssh_credentials(
    endpoint: repository_policy.ResolvedEndpoint,
    config: GlobalConfig,
    run_wide: git_admission.OperatorSSHCredentials | None,
) -> git_admission.OperatorSSHCredentials:
    """Resolve the named SSH provider for this exact endpoint attempt.

    Credential resolution intentionally happens after the immutable plan has
    selected ``endpoint``.  A configured identity scope is the existing csk
    provider registry; a run-wide operator selection is the explicit fallback
    provider.  An endpoint with a named provider cannot silently degrade to an
    anonymous/default SSH tool.
    """

    authentication = endpoint.authentication
    if authentication == "anonymous":
        raise _endpoint_provider_unavailable()

    # Lane precedence is unchanged: an explicit run-wide operator selection
    # covers every endpoint before any configured scope is consulted.
    if run_wide is not None and run_wide.selected:
        return run_wide

    rule = build_ssh_module.match(config.build_ssh, endpoint.identity)
    if rule is not None:
        try:
            return _rule_credentials(rule, endpoint.identity)
        except Exception as exc:
            # Any broker read problem becomes the positive auth-unavailable
            # class; the broker's own message never reaches the diagnostic.
            raise _endpoint_provider_unavailable() from exc

    # ``None`` is retained for declarations without a source-policy entry. It
    # still fails closed for SSH, but through the same classified attempt
    # boundary as a named provider with no operator selection.
    raise (
        _endpoint_provider_identity_refusal()
        if authentication is not None
        else _endpoint_provider_unavailable()
    )


def _endpoint_https_credentials(
    endpoint: repository_policy.ResolvedEndpoint,
    config: GlobalConfig,
    run_wide: OperatorHTTPSToken | None,
    operator_search_path: build_toolchain.OperatorSearchPath,
) -> git_admission.OperatorHTTPSCredentials | None:
    """Resolve the named HTTPS provider for this exact endpoint attempt."""

    git_admission.https_trust_args(config=config)
    authentication = endpoint.authentication
    if authentication is None or authentication == "anonymous":
        return None

    if run_wide is not None and run_wide.covers(endpoint.host):
        return git_admission.OperatorHTTPSCredentials(
            scope=endpoint.identity,
            host=endpoint.host,
            source="env",
            username=run_wide.username,
            token_value=run_wide.token,
        )

    rule = build_https_module.match(config.build_https, endpoint.identity)
    if rule is None:
        raise _endpoint_provider_identity_refusal()
    try:
        return _https_rule_credentials(
            rule,
            endpoint.identity,
            _operator_git_path(operator_search_path),
            resolved_host=endpoint.host,
        )
    except Exception as exc:
        # Any broker read problem becomes the positive auth-unavailable
        # class; the broker's own message never reaches the diagnostic.
        raise _endpoint_provider_unavailable() from exc


def _prompt_build_https_rule(
    skill_name: str,
    command: str,
    canonical_identity: str,
    git_executable: str | None = None,
) -> tuple[build_https_module.BuildHTTPSRule | None, bool]:
    """Ask the operator for a token selection for one unmatched HTTPS repository.

    Returns (rule, persist).  Discovery only lists what exists; entering a
    token stores it in the manager keyring immediately so the config itself
    never carries a secret.  Credential calls use the same pinned operator
    Git as ``_https_rule_credentials``, so the prompt sees exactly the
    material the later resolution will read.
    """

    namespace = build_https_module.default_scope(canonical_identity)
    host = canonical_identity.split("/", 1)[0]
    print(
        f"Skill {terminal_text(skill_name)!r} builds {terminal_text(command)!r} from the private HTTPS repository\n"
        f"  {terminal_text(canonical_identity)}\n"
        "No build-HTTPS credentials are configured for this scope."
    )
    material = build_https_module.discover_host_material(
        host, git=git_executable, home=build_https_module.resolve_operator_home()
    )
    options: list[tuple[str, str]] = []
    if material.host_credentials:
        shown = material.host_username or "?"
        options.append(
            (f"reuse your Git HTTPS credentials for {host} (user {shown})", "git-credentials")
        )
    options.append(
        ("enter a personal access token now (saved by your Git helper)", "login")
    )
    print("Detected candidates:")
    for index, (label, _) in enumerate(options, start=1):
        marker = "   <- default" if index == 1 and len(options) > 1 else ""
        print(f"  [{index}] {terminal_text(label)}{terminal_text(marker)}")
    choice_raw = input(f"Select [1-{len(options)}, empty=1, n=abort]: ").strip().lower()
    if choice_raw in {"n", "no"}:
        return None, False
    try:
        choice = int(choice_raw) if choice_raw else 1
        _, kind = options[choice - 1]
    except (ValueError, IndexError):
        print("Rejected: not a listed candidate")
        return None, False
    scope_answer = input(
        "Persist to config for future installs?\n"
        f"  [1] {terminal_text(namespace)}   (default)\n"
        f"  [2] {terminal_text(host)}\n"
        "  [3] this run only\n"
        "  or type a custom scope: "
    ).strip()
    persist = True
    if scope_answer in {"", "1"}:
        scope = namespace
    elif scope_answer == "2":
        scope = host
    elif scope_answer == "3":
        scope, persist = namespace, False
    else:
        scope = scope_answer
    try:
        build_ssh_module.validate_scope(scope)
        if not build_ssh_module.scope_matches(scope, canonical_identity):
            raise build_https_module.BuildHTTPSError(
                f"scope {scope!r} does not cover {canonical_identity}"
            )
    except (ValueError, build_https_module.BuildHTTPSError) as exc:
        print(f"Rejected: {terminal_text(exc)}")
        return None, False
    if kind == "login":
        import getpass

        token = getpass.getpass("Personal access token (hidden): ").strip()
        if not token:
            return None, False
        try:
            build_https_module.store_namespaced_token(
                scope,
                build_https_module.scope_host(scope),
                token,
                git=git_executable,
                home=build_https_module.resolve_operator_home(),
            )
        except build_https_module.BuildHTTPSError as exc:
            print(f"Rejected: {terminal_text(exc)}")
            return None, False
        rule = build_https_module.BuildHTTPSRule(scope=scope, token="keyring")
    else:
        rule = build_https_module.BuildHTTPSRule(scope=scope, token="git-credentials")
    return rule, persist


def _resolve_build_https_credentials(
    config: GlobalConfig,
    selected: list[tuple[closure.ClosureNode, str]],
    substitutions: dev_substitutions.DevManifest,
    *,
    run_wide: OperatorHTTPSToken | None,
    interactive: bool,
    messages: list[str],
    dry_run: bool,
    operator_search_path: build_toolchain.OperatorSearchPath | None = None,
) -> dict[tuple[str, str], git_admission.OperatorHTTPSCredentials | None]:
    """Select operator HTTPS tokens for every external build repository.

    Same shape and precedence as the SSH resolver: the run-wide
    ``CSK_BUILD_HTTPS_TOKEN`` capture covers every HTTPS repository (or, with
    ``CSK_BUILD_HTTPS_HOST`` set, exactly the repositories on that one host,
    because basic auth discloses the token to whichever host receives it),
    then the longest matching ``build_https`` scope, then an interactive
    prompt, then a
    fail-closed message carrying the exact fixing commands.  Public HTTPS
    repositories (no selection anywhere) keep fetching anonymously exactly as
    before — absence of a rule is not an error for HTTPS the way it is for
    SSH, because anonymous HTTPS is a real transport; the fail-closed path
    triggers only when a fetch would otherwise die on authentication, which
    Git reports and the operator retries after selecting credentials.
    """

    rules = config.build_https
    git_executable = _operator_git_path(operator_search_path)
    persisted: list[build_https_module.BuildHTTPSRule] = []
    selection: dict[
        tuple[str, str], git_admission.OperatorHTTPSCredentials | None
    ] = {}
    for node, name in selected:
        key = (node.name, name)
        command = node.spec.commands[name]
        repository = node.spec.build_repositories[command.repository or ""]
        substitution = substitutions.build_repository_substitution(
            node.name, repository.name
        )
        if substitution is not None and substitution.path is not None:
            selection[key] = None
            continue
        git = repository.git if substitution is None else substitution.git
        assert git is not None
        source = build_repository_model.parse_repository_source(git)
        if source.transport != "https":
            selection[key] = None
            continue
        git_admission.https_trust_args(config=config)
        host = source.identity.split("/", 1)[0]
        if run_wide is not None and run_wide.covers(host):
            selection[key] = git_admission.OperatorHTTPSCredentials(
                scope=host,
                host=host,
                source="env",
                username=run_wide.username,
                token_value=run_wide.token,
            )
            if dry_run:
                messages.append(
                    f"external build https: {source.identity} <- operator environment"
                )
            continue
        rule = build_https_module.match(rules, source.identity)
        if rule is None and interactive:
            rule, persist = _prompt_build_https_rule(
                node.name, name, source.identity, git_executable
            )
            if rule is not None:
                rules = rules + (rule,)
                if persist:
                    persisted.append(rule)
        if rule is None:
            # Anonymous HTTPS stays a first-class transport: no selection
            # means an unauthenticated fetch, which public repositories
            # satisfy and private ones fail closed inside the pinned fetch.
            selection[key] = None
            if dry_run:
                messages.append(
                    f"external build https: {source.identity} <- anonymous"
                )
            continue
        selection[key] = _https_rule_credentials(
            rule, source.identity, git_executable
        )
        if dry_run:
            messages.append(
                f"external build https: {source.identity} <- config scope {rule.scope!r}"
            )
    if persisted:
        # ``rules`` also carries this run's "this run only" answers; only the
        # rules the operator explicitly marked persist may reach the config.
        config_module.save_config(
            replace(config, build_https=config.build_https + tuple(persisted))
        )
        for rule in persisted:
            messages.append(
                f"build_https scope {rule.scope!r} saved to {config.path}"
            )
    return selection


#: Refusal text when external builds are attempted on an unqualified platform.
EXTERNAL_BUILDS_UNSUPPORTED_MESSAGE: Final = (
    "go-repository-v1 is supported only on macOS and Windows; "
    "Linux qualification is deferred"
)


def supports_external_builds() -> bool:
    """Return whether this platform publishes go-repository-v1 builds.

    This predicate is the product's own admission rule for external
    builds, and the only place that names the qualified platforms:
    ``_publish_external_builds`` refuses through it, and the
    draft-sources observed-membership gate asks it (never a retyped
    platform check) which scenario shape to certify. Behaviour and
    predicate are pinned together by
    ``test_draft_sources_external_build_support_agrees_with_product``:
    forcing the predicate either way must move the product the same
    way, so the two cannot drift apart silently.
    """
    return sys.platform in {"darwin", "win32"}


def _publish_external_builds(
    config: GlobalConfig,
    *,
    project_root: Path,
    nodes: list[closure.ClosureNode],
    substitutions: dev_substitutions.DevManifest,
    operator_search_path: build_toolchain.OperatorSearchPath,
    stack: ExitStack,
    dry_run: bool,
    marker_roots: tuple[Path, ...],
    ssh_credentials: git_admission.OperatorSSHCredentials | None = None,
    https_token: OperatorHTTPSToken | None = None,
    interactive: bool = False,
    packages: Mapping[str, PackageIdentity | None] | None = None,
) -> tuple[dict[str, dict[str, _PublishedBuild]], list[str]]:
    """Publish external builds, binding each result to its source package.

    ``packages`` maps provider names to source-types schema 1
    identities. A provider with a package selects build receipt
    schema 3 (the pipeline wraps the driver input with the package
    and addresses the receipt-3 cache namespace); without one the
    receipt-2 lineage runs untouched. Legacy callers pass nothing.
    """
    messages: list[str] = []
    selected = [
        (node, name)
        for node in nodes
        for name in sorted(_active_external_build_command_names(node))
    ]
    if not selected:
        return {}, []
    if not supports_external_builds():
        raise InstallError(EXTERNAL_BUILDS_UNSUPPORTED_MESSAGE)

    def is_network_build(item: tuple[closure.ClosureNode, str]) -> bool:
        node, name = item
        command = node.spec.commands[name]
        assert command.repository is not None
        repository = node.spec.build_repositories[command.repository]
        substitution = substitutions.build_repository_substitution(
            node.name, repository.name
        )
        return substitution is None or substitution.path is None

    network_selected = [item for item in selected if is_network_build(item)]
    local_selected = [item for item in selected if not is_network_build(item)]
    needs_source_policy = False
    for node, name in network_selected:
        command = node.spec.commands[name]
        assert command.repository is not None
        repository = node.spec.build_repositories[command.repository]
        substitution = substitutions.build_repository_substitution(
            node.name, repository.name
        )
        if substitution is None or substitution.path is None:
            needs_source_policy = True
            break
    source_policy = (
        config_module.load_source_policy(
            config_module.source_policy_path(config.path),
            reader_revision=2,
        )
        if needs_source_policy
        else None
    )
    # Resolve every network plan before any credential work.  Planning is pure:
    # it performs no I/O, so partitioning on the plan shape cannot leak a
    # side effect into the wrong lane.  Nothing downstream re-derives the
    # plan from the declaration.
    network_plans: dict[tuple[str, str], source_transport.AttemptPlan] = {}
    for plan_node, plan_name in network_selected:
        plan_command = plan_node.spec.commands[plan_name]
        assert plan_command.repository is not None
        plan_repository = plan_node.spec.build_repositories[plan_command.repository]
        plan_substitution = substitutions.build_repository_substitution(
            plan_node.name, plan_repository.name
        )
        plan_git = (
            plan_repository.git
            if plan_substitution is None
            else plan_substitution.git
        )
        assert plan_git is not None
        plan_source = build_repository_model.parse_repository_source(plan_git)
        network_plans[(plan_node.name, plan_name)] = (
            source_transport.plan_attempts(
                plan_source.identity,
                plan_git,
                source_policy,
            )
        )
    legacy_network_selected = [
        item
        for item in network_selected
        if _is_legacy_transport_plan(network_plans[(item[0].name, item[1])])
    ]
    # Legacy pre-resolution covers exactly the local builds and the legacy
    # declared endpoints, which keeps the released lane policy (including its
    # pre-acquisition credential errors and prompts) byte-identical.  Policy
    # plans with named providers never enter these maps: each named endpoint
    # resolves its own provider inside the classified attempt boundary, so a
    # missing or unavailable first-endpoint provider cannot stop a permitted
    # alternate before acquisition starts.
    legacy_selected = local_selected + legacy_network_selected
    ssh_selection = _resolve_build_ssh_credentials(
        config,
        legacy_selected,
        substitutions,
        run_wide=ssh_credentials,
        interactive=interactive,
        messages=messages,
        dry_run=dry_run,
    )
    https_selection = _resolve_build_https_credentials(
        config,
        legacy_selected,
        substitutions,
        run_wide=https_token,
        interactive=interactive,
        messages=messages,
        dry_run=dry_run,
        operator_search_path=operator_search_path,
    )
    git_tools: dict[
        tuple[
            bool,
            git_admission.OperatorSSHCredentials | None,
            git_admission.OperatorHTTPSCredentials | None,
        ],
        git_admission.GitTool,
    ] = {}

    def _git_tool_for(
        credentials: git_admission.OperatorSSHCredentials | None,
        https: git_admission.OperatorHTTPSCredentials | None = None,
        *,
        require_ssh: bool | None = None,
        trust_https: bool = False,
        timeout_seconds: float = 10.0,
        deadline: float | None = None,
    ) -> git_admission.GitTool:
        selected_ssh = credentials is not None if require_ssh is None else require_ssh
        key = (selected_ssh, credentials, https)
        if key not in git_tools:
            git_tools[key] = _external_git_tool(
                operator_search_path,
                require_ssh=selected_ssh,
                ssh_credentials=credentials,
                https_credentials=https,
                https_trust=git_admission.https_trust_args(config=config),
                timeout_seconds=timeout_seconds,
                deadline=deadline,
            )
        tool = git_tools[key]
        if trust_https:
            # Local admission ignores this field; network admission rechecks
            # the selected bundle before creating its credential environment.
            tool = replace(tool, https_trust_args=git_admission.https_trust_args(config=config))
        return tool
    private_base = Path(
        stack.enter_context(
            tempfile.TemporaryDirectory(prefix="csk-external-build-operation-")
        )
    )
    toolchain_config = build_toolchain.ToolchainConfig(
        private_base=private_base,
        operator_search_path=operator_search_path,
        forbidden_roots=tuple(
            path for path in (project_root, config.skills_root, *(node.repo for node in nodes))
            if path.exists()
        ),
        go_future_families=config_module.resolve_go_future_families(config.builds),
        provisioning_home=config.path.parent,
        allow_toolchain_download=not dry_run,
    )
    session = stack.enter_context(build_toolchain.establish_toolchain(toolchain_config))
    compiler = build_repository_pipeline.ExistingGoV1Session(session)
    store = build_repository_pipeline.DiskProtectedStore(
        config.path.parent / "external-builds"
    )
    project_identity = locking.canonical_project_identity(project_root)
    published: dict[str, dict[str, _PublishedBuild]] = {}
    requests: list[build_repository_pipeline.PipelineRequest] = []
    for node, name in selected:
        command = node.spec.commands[name]
        assert command.repository is not None and command.target is not None
        repository = node.spec.build_repositories[command.repository]
        substitution = substitutions.build_repository_substitution(
            node.name, repository.name
        )
        effective = _external_effective_state(
            project_identity, repository, substitution
        )
        network_plan = network_plans.get((node.name, name))
        git_tool: git_admission.GitTool | None = None
        if substitution is not None and substitution.path is not None:
            git_tool = _git_tool_for(
                ssh_selection[(node.name, name)], https_selection[(node.name, name)]
            )
        elif network_plan is not None and _is_legacy_transport_plan(network_plan):
            # Bind the pre-resolved declaration's HTTPS trust before Git's
            # identity probes; local and SSH tools do not need a CA bundle.
            git_tool = _git_tool_for(
                ssh_selection[(node.name, name)], https_selection[(node.name, name)],
                trust_https=network_plan.endpoints[0].transport == "https",
            )

        def endpoint_tool(
            endpoint: repository_policy.ResolvedEndpoint,
            limits: git_admission.Limits | None = None,
        ) -> git_admission.GitTool:
            """Bind each NAMED policy endpoint to its transport's broker lane.

            This callback only serves plans with policy entries: every
            endpoint it sees carries an opaque operator provider name.  A
            policy may reverse the declared URL's transport, so one static
            GitTool cannot safely represent both attempts.  Resolution reads
            the endpoint's own transport, host and provider name; legacy
            declared endpoints never reach this callback.
            """

            timeout_seconds = 10.0 if limits is None else limits.timeout_seconds
            deadline = None if limits is None else limits.deadline
            if endpoint.transport == "ssh":
                selected_ssh = _endpoint_ssh_credentials(
                    endpoint,
                    config,
                    ssh_credentials,
                )
                return _git_tool_for(
                    selected_ssh,
                    None,
                    require_ssh=True,
                    timeout_seconds=timeout_seconds,
                    deadline=deadline,
                )

            selected_https = _endpoint_https_credentials(
                endpoint,
                config,
                https_token,
                operator_search_path,
            )
            return _git_tool_for(
                None,
                selected_https,
                require_ssh=False,
                trust_https=True,
                timeout_seconds=timeout_seconds,
                deadline=deadline,
            )

        def acquire(
            name: str = name,
            node: closure.ClosureNode = node,
            repository: build_repository_model.BuildRepository = repository,
            substitution: dev_substitutions.BuildRepositorySubstitution | None = substitution,
            effective: build_repository_pipeline.EffectiveState = effective,
            git_tool: git_admission.GitTool | None = git_tool,
            network_plan: source_transport.AttemptPlan | None = network_plan,
        ) -> git_admission.Snapshot:
            if substitution is not None and substitution.path is not None:
                assert git_tool is not None
                return git_admission.admit_local(substitution.path, git_tool)
            git = repository.git if substitution is None else substitution.git
            assert git is not None
            tag = repository.tag
            if substitution is not None:
                tag = (
                    substitution.ref_value
                    if substitution.ref_kind == "tag"
                    else None
                )
                if substitution.ref_kind == "branch":
                    raise InstallError(
                        "network build repository branch substitutions require "
                        "an independently pinned revision"
                    )
            assert network_plan is not None
            # Legacy declared endpoints ride the pre-resolved released tool;
            # named policy endpoints resolve per attempt inside the boundary.
            # The predicate reads the same plan object the loop admitted, so
            # the two credential routes cannot disagree about which plan
            # they serve.
            legacy_tool = (
                git_tool if _is_legacy_transport_plan(network_plan) else None
            )
            try:
                return source_transport.acquire_plan(
                    network_plan,
                    build_repository_model.LockedCommit(
                        effective.object_format, effective.commit
                    ),
                    legacy_tool,
                    tag=tag,
                    tool_for_endpoint=None if legacy_tool is not None else endpoint_tool,
                    lane=source_transport.LANE_EXTERNAL_BUILD,
                ).snapshot
            except git_admission.GitAdmissionError as exc:
                exc.add_note(
                    f"build repository {network_plan.identity!r}; "
                    f"command {name!r} of skill {node.name!r}"
                )
                raise

        node_package = packages.get(node.name) if packages is not None else None
        requests.append(
            build_repository_pipeline.PipelineRequest(
                operation=(
                    build_repository_pipeline.Operation.DRY_RUN
                    if dry_run
                    else build_repository_pipeline.Operation.INSTALL
                ),
                command=name,
                target=command.target,
                declared=build_repository_pipeline.declared_state(repository),
                effective=effective,
                acquire=acquire,
                audit=_external_static_audit,
                store=store,
                compiler=compiler,
                endpoints=(
                    network_plan.endpoints if network_plan is not None else ()
                ),
                offline_snapshot_key=_existing_external_snapshot_key(
                    marker_roots, node.name, name
                ),
                package=node_package,
            )
        )
    results = build_repository_pipeline.run_pipelines(requests)
    for (node, name), result in zip(selected, results, strict=True):
        command = node.spec.commands[name]
        assert command.repository is not None
        repository = node.spec.build_repositories[command.repository]
        node_package = packages.get(node.name) if packages is not None else None
        messages.append(
            f"external build {node.name}.{name}: {result.state} "
            f"source={result.build_source} cache={result.cache_key}"
        )
        if dry_run:
            continue
        if (
            result.cache_key is None
            or result.receipt is None
            or result.artifact is None
            or result.subject is None
            or result.build_source is None
        ):
            raise InstallError(f"external build {terminal_text(node.name)}.{terminal_text(name)} returned incomplete state")
        receipt_value = protocol_json.loads_canonical(result.receipt)
        assert isinstance(receipt_value, dict)
        artifact_value = receipt_value.get("artifact")
        assert isinstance(artifact_value, dict)
        artifact_relative = artifact_value.get("path")
        if not isinstance(artifact_relative, str):
            raise InstallError("external build receipt has no artifact path")
        receipt_schema_version = receipt_value.get("schema_version")
        if node_package is None:
            if receipt_schema_version != 2:
                raise InstallError(
                    f"external build {terminal_text(node.name)}.{terminal_text(name)} returned receipt "
                    f"schema {terminal_text(receipt_schema_version)!r} without a source package"
                )
        elif receipt_schema_version != 3:
            raise InstallError(
                f"external build {terminal_text(node.name)}.{terminal_text(name)} returned receipt "
                f"schema {terminal_text(receipt_schema_version)!r} for a source package"
            )
        selected_state = result.subject.effective
        substitution_record = (
            install_marker.MarkerRepositorySubstitution(
                type=selected_state.substitution.type,
                ref=(
                    install_marker.MarkerRepositoryRef(
                        selected_state.substitution.ref_kind,
                        selected_state.substitution.ref_value or "",
                    )
                    if selected_state.substitution.ref_kind is not None
                    else None
                ),
            )
            if selected_state.substitution is not None
            else None
        )
        build_source_identity = build_source.BuildSourceIdentity(
            "curator-build-source-v1", result.build_source
        )
        receipt_sha256 = "sha256:" + hashlib.sha256(result.receipt).hexdigest()
        artifact_sha256 = "sha256:" + hashlib.sha256(result.artifact).hexdigest()
        marker_record: install_marker.MarkerBuild
        if node_package is None:
            marker_record = install_marker.InstallMarkerBuildV3(
                driver=build_repository_model.GO_REPOSITORY_V1_DRIVER,
                receipt_schema_version=2,
                execution_policy=build_metadata.PORTABLE_EXECUTION_POLICY,
                repository=repository.name,
                declared_identity=install_marker.MarkerRepositoryIdentity(
                    "network-git", repository.identity
                ),
                declared_locked_commit=install_marker.MarkerRepositoryCommit(
                    repository.locked_commit.object_format,
                    repository.locked_commit.hex,
                ),
                declared_tag=repository.tag,
                effective_identity=install_marker.MarkerRepositoryIdentity(
                    selected_state.identity_kind, selected_state.identity
                ),
                object_format=selected_state.object_format,
                commit=selected_state.commit,
                substituted=selected_state.substituted,
                substitution=substitution_record,
                build_source=build_source_identity,
                descriptor_target=command.target,
                cache_key=result.cache_key,
                receipt_sha256=receipt_sha256,
                artifact_sha256=artifact_sha256,
                artifact_path=artifact_relative,
            )
            artifact_namespace = build_repository_pipeline.ARTIFACTS_NAMESPACE
        else:
            marker_record = install_marker.InstallMarkerBuildV5(
                driver=build_repository_model.GO_REPOSITORY_V1_DRIVER,
                receipt_schema_version=3,
                execution_policy=build_metadata.PORTABLE_EXECUTION_POLICY,
                repository=repository.name,
                declared_identity=install_marker.MarkerRepositoryIdentity(
                    "network-git", repository.identity
                ),
                declared_locked_commit=install_marker.MarkerRepositoryCommit(
                    repository.locked_commit.object_format,
                    repository.locked_commit.hex,
                ),
                declared_tag=repository.tag,
                effective_identity=install_marker.MarkerRepositoryIdentity(
                    selected_state.identity_kind, selected_state.identity
                ),
                object_format=selected_state.object_format,
                commit=selected_state.commit,
                substituted=selected_state.substituted,
                substitution=substitution_record,
                build_source=build_source_identity,
                descriptor_target=command.target,
                cache_key=result.cache_key,
                receipt_sha256=receipt_sha256,
                artifact_sha256=artifact_sha256,
                artifact_path=artifact_relative,
            )
            artifact_namespace = build_repository_pipeline.ARTIFACTS_V3_NAMESPACE
        artifact_path = (
            store.root
            / artifact_namespace
            / result.cache_key.removeprefix("sha256:")
            / build_metadata.derived_cache_artifact_name(artifact_relative)
        )
        published.setdefault(node.name, {})[name] = _PublishedBuild(
            plan=None,
            inspection=None,
            marker=marker_record,
            artifact_path=artifact_path,
            receipt_bytes=result.receipt,
            build_source_identity=build_source_identity,
        )
    return published, messages


def _active_script_owners(
    nodes: list[closure.ClosureNode],
) -> dict[str, str]:
    owners: dict[str, str] = {}
    for node in nodes:
        for command in node.active_commands():
            owners[command] = node.name
    return owners


def _project_generation_probe(
    config: GlobalConfig,
    project: ProjectConfig,
) -> build_planner.FilesystemGenerationProbe:
    csk_home = config.path.parent
    user_home = Path.home()
    paths = (
        config.path,
        project.path / manifest.MANIFEST_NAME,
        project.path / dev_substitutions.DEV_MANIFEST_NAME,
        hybrid.hybrid_manifest_path(csk_home),
        project.path / ".agents" / "skills",
        hybrid.hybrid_skills_root(csk_home),
        csk_home / "audit",
        csk_home / "builds",
        csk_home / "cache" / "registry",
        csk_home / "state" / "registry",
        project.path / ".mcp.json",
        project.path / ".cursor" / "mcp.json",
        project.path / ".codex" / "config.toml",
        project.path / ".gemini" / "settings.json",
        project.path / "opencode.json",
        project.path / "opencode.jsonc",
        project.path / ".claude" / "settings.json",
        project.path / ".claude" / "settings.local.json",
        user_home / ".claude.json",
        user_home / ".cursor" / "mcp.json",
        user_home / ".codex" / "config.toml",
        user_home / ".gemini" / "settings.json",
        user_home / ".codeium" / "windsurf" / "mcp_config.json",
        user_home / ".config" / "opencode" / "opencode.json",
        user_home / ".config" / "opencode" / "opencode.jsonc",
    )
    return build_planner.FilesystemGenerationProbe(paths)


def _materialization_targets(
    config: GlobalConfig,
    project: ProjectConfig,
    nodes: list[closure.ClosureNode],
    hybrid_decls: list[hybrid.HybridDecl],
    hybrid_store_names: set[str],
    agents: list[str],
) -> tuple[
    tuple[_MaterializationTarget, ...],
    tuple[adapters.AdapterTarget, ...],
]:
    adapters.warn_unknown_agents(agents)
    home = Path(os.path.abspath(config.path.parent))
    project_root = Path(os.path.abspath(project.path))
    if dispatch.publish_supported():
        dispatch.check_project_home_separation(home, project_root)
    project_skills = project_root / ".agents" / "skills"
    hybrid_skills = hybrid.hybrid_skills_root(home)
    runtime_root = home / "runtime"
    project_bin = project_root / ".agents" / "bin"
    shims.require_real_managed_dir(
        project_root / ".agents",
        label="Managed directory",
        allow_missing=True,
    )
    shims.require_real_managed_dir(
        home / "hybrid",
        label="Managed directory",
        allow_missing=True,
    )
    targets: list[_MaterializationTarget] = []

    project_names = {
        node.name
        for node in nodes
        if node.name not in hybrid_store_names
    }
    for name in sorted(project_names):
        targets.append(
            _MaterializationTarget(
                target_class="10-context",
                identifier=f"project/{name}",
                live_path=project_skills / name,
                kind="entry",
            )
        )
    for name in sorted(hybrid_store_names):
        targets.append(
            _MaterializationTarget(
                target_class="10-context",
                identifier=f"hybrid/{name}",
                live_path=hybrid_skills / name,
                kind="entry",
            )
        )

    all_hybrid_names = {item.decl.name for item in hybrid_decls}
    targets.extend(
        _stale_entry_targets(
            project_skills,
            project_names,
            identifier_prefix="context/project",
        )
    )
    targets.extend(
        _stale_entry_targets(
            hybrid_skills,
            all_hybrid_names | hybrid_store_names,
            identifier_prefix="context/hybrid",
        )
    )

    for node in nodes:
        if not node.active_commands():
            continue
        targets.append(
            _MaterializationTarget(
                target_class="20-runtime",
                identifier=f"{node.name}/{node.resolved.commit}",
                live_path=(
                    runtime_root
                    / node.name
                    / node.resolved.commit
                ),
                kind="entry",
            )
        )
    runtime_references = _runtime_references_for_plan(
        config,
        project_root,
        nodes,
        all_hybrid_names | hybrid_store_names,
    )
    if shims.require_real_managed_dir(
        runtime_root,
        label="Runtime directory",
        allow_missing=True,
    ):
        for skill_dir in runtime_root.iterdir():
            if not skill_dir.is_dir() or skill_dir.is_symlink():
                continue
            for commit_dir in skill_dir.iterdir():
                if (
                    not commit_dir.is_dir()
                    and not commit_dir.is_symlink()
                ):
                    continue
                if (
                    skill_dir.name,
                    commit_dir.name,
                ) in runtime_references:
                    continue
                targets.append(
                    _MaterializationTarget(
                        target_class="80-removal",
                        identifier=(
                            f"runtime/{skill_dir.name}/"
                            f"{commit_dir.name}"
                        ),
                        live_path=commit_dir,
                        kind="entry",
                    )
                )

    command_names = _active_command_names(nodes)
    expected_shims = {
        shims.shim_path(project_bin, name)
        for name in command_names
    }
    for name in sorted(command_names):
        targets.append(
            _MaterializationTarget(
                target_class="30-shim-canonical",
                identifier=name,
                live_path=shims.shim_path(project_bin, name),
                kind="entry",
            )
        )
    if shims.require_real_managed_dir(project_bin, allow_missing=True):
        for child in project_bin.iterdir():
            try:
                child_info = child.lstat()
            except FileNotFoundError:
                continue
            if (
                (
                    stat.S_ISREG(child_info.st_mode)
                    or stat.S_ISLNK(child_info.st_mode)
                )
                and child not in expected_shims
            ):
                targets.append(
                    _MaterializationTarget(
                        target_class="80-removal",
                        identifier=f"shim/{child.name}",
                        live_path=child,
                        kind="entry",
                    )
                )

    for name in ("env.ps1", "env.sh"):
        targets.append(
            _MaterializationTarget(
                target_class="50-env-file",
                identifier=name,
                live_path=project_root / ".agents" / name,
            )
        )

    if hook_trust.approval_store_problem(home) is None:
        targets.append(
            _MaterializationTarget("55-hook-approvals", "project-shell", home / hook_trust.STATE_FILE)
        )

    project_context_names = tuple(
        sorted(
            node.name
            for node in nodes
            if (
                node.context_active
                and node.name not in hybrid_store_names
            )
        )
    )
    hybrid_context_names = tuple(
        sorted(
            node.name
            for node in nodes
            if node.context_active and node.name in hybrid_store_names
        )
    )
    adapter_groups = [
        adapters.AdapterGroup(
            canonical_root=project_skills,
            skill_names=project_context_names,
        ),
        adapters.AdapterGroup(
            canonical_root=hybrid_skills,
            skill_names=hybrid_context_names,
        ),
    ]
    adapter_targets = adapters.plan_project_adapter_targets(
        project_root,
        agents,
        adapter_groups,
    )
    targets.extend(
        _MaterializationTarget(
            target_class=target.target_class,
            identifier=target.identifier,
            live_path=target.live_path,
            kind=target.kind,
        )
        for target in adapter_targets
    )
    targets.append(
        _MaterializationTarget(
            target_class="90-consumer",
            identifier=consumers.REGISTRY_NAME,
            live_path=consumers.registry_path(home),
        )
    )
    keys = [_target_key(target) for target in targets]
    if len(keys) != len(set(keys)):
        raise InstallError("materialization plan contains duplicate targets")
    return tuple(targets), adapter_targets


def _stale_entry_targets(
    root: Path,
    expected: set[str],
    *,
    identifier_prefix: str,
) -> list[_MaterializationTarget]:
    targets: list[_MaterializationTarget] = []
    if not shims.require_real_managed_dir(
        root,
        label="Managed directory",
        allow_missing=True,
    ):
        return targets
    for child in root.iterdir():
        try:
            child_info = child.lstat()
        except FileNotFoundError:
            continue
        if child.name.startswith("."):
            if _is_dead_install_orphan(child):
                targets.append(
                    _MaterializationTarget(
                        target_class="80-removal",
                        identifier=(
                            f"{identifier_prefix}/orphan/{child.name}"
                        ),
                        live_path=child,
                        kind="entry",
                    )
                )
            continue
        if child.name in expected:
            continue
        if not stat.S_ISDIR(child_info.st_mode) and not stat.S_ISLNK(
            child_info.st_mode
        ):
            continue
        targets.append(
            _MaterializationTarget(
                target_class="80-removal",
                identifier=f"{identifier_prefix}/{child.name}",
                live_path=child,
                kind="entry",
            )
        )
    return targets


def _is_dead_install_orphan(path: Path) -> bool:
    match = _INSTALL_ORPHAN_RE.fullmatch(path.name)
    return (
        match is not None
        and not locking._pid_alive(int(match.group(1)))
    )


def _runtime_references_for_plan(
    config: GlobalConfig,
    project_root: Path,
    nodes: list[closure.ClosureNode],
    retained_hybrid_names: set[str],
) -> set[tuple[str, str]]:
    references = {
        (node.name, node.resolved.commit)
        for node in nodes
    }
    references.update(
        _marker_references(
            config.path.parent / "global" / "skills"
        )
    )
    references.update(
        _marker_references(
            hybrid.hybrid_skills_root(config.path.parent),
            only=retained_hybrid_names,
        )
    )
    current = project_root.resolve()
    seen = {current}
    for configured in config.projects.values():
        resolved = configured.path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        references.update(
            _marker_references(
                resolved / ".agents" / "skills"
            )
        )
    for consumer in consumers.load_consumers(config.path.parent):
        resolved = consumer.resolve()
        if resolved in seen or not resolved.exists():
            continue
        seen.add(resolved)
        references.update(
            _marker_references(
                resolved / ".agents" / "skills"
            )
        )
    # Dispatch-pinned commits stay until a new generation commits: an
    # interrupted publication must leave the active generation's bytes
    # intact, and the post-install collector reclaims superseded ones.
    references.update(
        dispatch.referenced_skill_commits(config.path.parent)
    )
    return references


def _target_key(target: _MaterializationTarget) -> tuple[str, str]:
    return target.target_class, target.identifier


def _capture_target_preimages(
    targets: tuple[_MaterializationTarget, ...],
    *, home: Path,
) -> dict[tuple[str, str], str]:
    published_trees.validate_legacy_store(home)
    for target in targets:
        if target.target_class == "20-runtime" or target.identifier.startswith("runtime/"):
            published_trees.validate_legacy_runtime(target.live_path, home=home)
        else:
            published_trees.validate_context(target.live_path, home=home)
    return {
        _target_key(target): transactions.digest_target(
            target.live_path,
            kind=target.kind,
        )
        for target in targets
    }


def _assert_target_preimages_current(
    targets: tuple[_MaterializationTarget, ...],
    expected: Mapping[tuple[str, str], str],
) -> None:
    for target in targets:
        key = _target_key(target)
        if (
            transactions.digest_target(
                target.live_path,
                kind=target.kind,
            )
            != expected[key]
        ):
            raise _concurrent_state_change(
                f"materialization target changed before commit: "
                f"{target.target_class}/{target.identifier}"
            )


def _build_private_misses(
    config: GlobalConfig,
    nodes: list[closure.ClosureNode],
    providers: tuple[build_planner.BuildProvider, ...],
    plans: tuple[build_planner.BuildPlan, ...],
    operator_search_path: build_toolchain.OperatorSearchPath,
    cache_backend: build_cache.BuildCacheBackend,
    stack: ExitStack,
    *,
    operation_roots: tuple[Path, ...],
    allow_source_aware: bool = False,
) -> dict[str, build_cache.CachePublication]:
    candidates = [
        plan
        for plan in plans
        if plan.inspection.status is not build_cache.CacheEntryStatus.HIT
    ]
    for plan in candidates:
        if plan.inspection.status is build_cache.CacheEntryStatus.UNSUPPORTED:
            raise InstallError(
                f"{terminal_text(plan.driver)} cache is unavailable: "
                f"{terminal_text(plan.inspection.reason)}"
            )
    if not candidates:
        return {}

    private_base = Path(
        stack.enter_context(
            tempfile.TemporaryDirectory(prefix="csk-build-operation-")
        )
    )
    selected_executables = {plan.go_executable for plan in plans}
    if len(selected_executables) != 1 or None in selected_executables:
        raise _concurrent_state_change(
            "the selected Go executable is missing or changed between planning and build"
        )
    selected_executable = next(iter(selected_executables))
    assert selected_executable is not None
    toolchain_config = build_toolchain.ToolchainConfig(
        private_base=private_base,
        operator_search_path=operator_search_path,
        forbidden_roots=tuple(
            path
            for path in (
                *operation_roots, config.skills_root, *(node.repo for node in nodes),
                *(provider.snapshot.path for provider in providers),
            )
            if path.exists()
        ),
        go_future_families=config_module.resolve_go_future_families(config.builds),
        provisioning_home=config.path.parent,
        go_executable=selected_executable,
    )
    session = stack.enter_context(build_toolchain.establish_toolchain(toolchain_config))
    for plan in plans:
        if isinstance(plan.input, build_metadata.SourceAwareBuildInput):
            if not allow_source_aware:
                raise InstallError(
                    f"{terminal_text(plan.provider)}.{terminal_text(plan.command)} selected a receipt-3 build input, "
                    "which the legacy build lane cannot publish"
                )
            plan_toolchain = plan.input.build.toolchain
        else:
            if allow_source_aware:
                raise InstallError(
                    f"{terminal_text(plan.provider)}.{terminal_text(plan.command)} selected a legacy build input, "
                    "which the source-aware build lane cannot publish"
                )
            plan_toolchain = plan.input.toolchain
        if session.target != plan.input.target or session.toolchain != plan_toolchain:
            raise _concurrent_state_change(
                "the selected Go toolchain changed between planning and build"
            )

    providers_by_name = {provider.name: provider for provider in providers}
    publications: dict[str, build_cache.CachePublication] = {}
    for plan in candidates:
        if isinstance(plan.input, build_metadata.SourceAwareBuildInput):
            if not allow_source_aware:
                raise InstallError(
                    f"{terminal_text(plan.provider)}.{terminal_text(plan.command)} selected a receipt-3 build input, "
                    "which the legacy build lane cannot publish"
                )
        elif allow_source_aware:
            raise InstallError(
                f"{terminal_text(plan.provider)}.{terminal_text(plan.command)} selected a legacy build input, "
                "which the source-aware build lane cannot publish"
            )
        provider = providers_by_name.get(plan.provider)
        if provider is None:
            raise _concurrent_state_change(
                f"build provider disappeared before build: {plan.provider}"
            )
        with locking.BuildLock(config.path.parent, plan.cache_key):
            inspection = cache_backend.inspect(
                build_cache.CacheExpectation(input=plan.input)
            )
            if inspection.status is build_cache.CacheEntryStatus.HIT:
                continue
            if inspection.status is build_cache.CacheEntryStatus.UNSUPPORTED:
                raise InstallError(
                    f"{terminal_text(plan.driver)} cache is unavailable: "
                    f"{terminal_text(inspection.reason)}"
                )
            command = next(
                (
                    candidate
                    for candidate in provider.commands
                    if candidate.name == plan.command
                ),
                None,
            )
            if command is None:
                raise _concurrent_state_change(
                    f"build command disappeared before build: "
                    f"{plan.provider}.{plan.command}"
                )

            def run_build(
                frozen: build_source.FrozenSnapshot,
                command_spec: build_planner.BuildCommand = command,
                provider_spec: build_planner.BuildProvider = provider,
            ) -> go_v1.BuildResult:
                command_object: dict[str, Any] = {
                    "type": "build",
                    "driver": command_spec.driver,
                    "source_dir": command_spec.source_dir,
                }
                if command_spec.modules:
                    command_object["modules"] = list(command_spec.modules)
                return build_repository_pipeline.build_go_v1(
                    go_v1.BuildRequest(
                        toolchain_session=session,
                        source_snapshot=frozen,
                        command_object=command_object,
                        build_root=command_spec.build_root,
                        source_dir=command_spec.source_dir,
                        command=command_spec.name,
                        modules=command_spec.modules,
                        build_roots=provider_spec.build_roots,
                        runtime_roots=provider_spec.runtime_roots,
                    )
                )

            built = provider.snapshot.use(run_build)
            artifact = built.artifact
            if artifact.metadata.path != plan.input.artifact_path:
                raise InstallError(
                    f"{terminal_text(plan.provider)}.{terminal_text(plan.command)} produced artifact "
                    f"{terminal_text(artifact.metadata.path)!r}, expected "
                    f"{terminal_text(plan.input.artifact_path)!r}"
                )
            # The artifact was produced by the compiler inside the manager's
            # private operation root, but only POSIX gives it the private,
            # owner-controlled state publication requires.
            build_cache.make_publication_source_private(artifact.staged_path)
            built_artifact = build_metadata.BuildArtifact(
                path=artifact.metadata.path,
                sha256=artifact.metadata.sha256,
                size=artifact.metadata.size,
            )
            if isinstance(plan.input, build_metadata.SourceAwareBuildInput):
                receipt_bytes = build_metadata.canonical_receipt_v3_bytes(
                    build_metadata.build_receipt_v3(plan.input, built_artifact)
                )
            else:
                receipt_bytes = build_metadata.canonical_receipt_bytes(
                    build_metadata.build_receipt(plan.input, built_artifact)
                )
            publications[plan.cache_key] = build_cache.CachePublication(
                input=plan.input,
                receipt_bytes=receipt_bytes,
                artifact_source=artifact.staged_path,
            )
    return publications


def _revalidate_closure(
    nodes: list[closure.ClosureNode],
    providers: tuple[build_planner.BuildProvider, ...],
) -> None:
    by_name = {node.name: node for node in nodes}
    if len(by_name) != len(nodes):
        raise _concurrent_state_change(
            "dependency closure ownership changed before commit"
        )
    for node in nodes:
        resolved = git_ops.resolve_ref(
            node.repo,
            node.decl.ref.kind,
            node.decl.ref.value,
        )
        if resolved.commit != node.resolved.commit:
            raise _concurrent_state_change(
                f"resolved source changed before commit: {node.name}"
            )
    for provider in providers:
        provider_node = by_name.get(provider.name)
        if provider_node is None:
            raise _concurrent_state_change(
                f"build provider disappeared before commit: {provider.name}"
            )
        provider.snapshot.recheck()
        expected_commands = _active_local_build_command_names(provider_node)
        if {command.name for command in provider.commands} != expected_commands:
            raise _concurrent_state_change(
                f"build activation changed before commit: {provider.name}"
            )
    closure.detect_active_command_collisions(nodes)
    build_planner.detect_command_collisions(
        providers,
        occupied=_active_script_owners(nodes),
    )


def _publish_planned_builds(
    csk_home: Path,
    plans: tuple[build_planner.BuildPlan, ...],
    publications: Mapping[str, build_cache.CachePublication],
    cache_backend: build_cache.BuildCacheBackend,
    home_lock: locking.ManagerHomeLock,
) -> dict[str, dict[str, _PublishedBuild]]:
    published: dict[str, dict[str, _PublishedBuild]] = {}
    for plan in plans:
        expectation = build_cache.CacheExpectation(input=plan.input)
        inspection = cache_backend.inspect(expectation)
        if inspection.status is not build_cache.CacheEntryStatus.HIT:
            publication = publications.get(plan.cache_key)
            if publication is None:
                raise _concurrent_state_change(
                    f"cache winner changed before commit: "
                    f"{plan.provider}.{plan.command}"
                )
            cache_backend.publish(publication, guard=home_lock)
            inspection = cache_backend.inspect(expectation)
        if (
            inspection.status is not build_cache.CacheEntryStatus.HIT
            or inspection.receipt is None
            or inspection.receipt_sha256 is None
            or inspection.artifact_path is None
        ):
            raise InstallError(
                f"{terminal_text(plan.driver)} cache did not yield a verified winner for "
                f"{terminal_text(plan.provider)}.{terminal_text(plan.command)}: {terminal_text(inspection.reason)}"
            )
        receipt = inspection.receipt
        marker = install_marker.InstallMarkerBuild(
            driver=plan.driver,
            cache_key=plan.cache_key,
            receipt_sha256=inspection.receipt_sha256,
            artifact_sha256=receipt.artifact.sha256,
            artifact_path=receipt.artifact.path,
        )
        published.setdefault(plan.provider, {})[plan.command] = (
            _PublishedBuild(
                plan=plan,
                inspection=inspection,
                marker=marker,
            )
        )
    return published


def _active_command_names(nodes: list[closure.ClosureNode]) -> set[str]:
    commands: set[str] = set()
    for node in nodes:
        commands.update(node.active_commands())
        commands.update(_active_build_command_names(node))
    return commands


def _commit_materialization(
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    *,
    nodes: list[closure.ClosureNode],
    hybrid_decls: list[hybrid.HybridDecl],
    hybrid_store_names: set[str],
    agents: list[str],
    effective_locale: str | None,
    mcp_found: Mapping[str, dict[str, list[str]]],
    registry_attest: Mapping[str, dict[str, object]],
    published_builds: Mapping[str, Mapping[str, _PublishedBuild]],
    materialization_targets: tuple[_MaterializationTarget, ...],
    adapter_targets: tuple[adapters.AdapterTarget, ...],
    target_preimages: Mapping[tuple[str, str], str],
    expected_generation: Mapping[str, str],
    engine: transactions.TransactionEngine,
    home_lock: locking.ManagerHomeLock,
) -> list[str]:
    physical_project_parent = project.path.resolve(strict=False).parent
    staging_parents = tuple(
        dict.fromkeys((physical_project_parent, config.path.parent))
    )
    with ExitStack() as staging_stack:
        staging_root: Path | None = None
        staging_errors: list[str] = []
        for parent in staging_parents:
            try:
                temporary = staging_stack.enter_context(
                    tempfile.TemporaryDirectory(
                        prefix=".csk-materialization-plan-",
                        dir=parent,
                    )
                )
            except OSError as exc:
                staging_errors.append(f"{terminal_text(parent)}: {terminal_text(exc)}")
                continue
            staging_root = Path(temporary)
            break
        if staging_root is None:
            raise InstallError(
                "cannot create private materialization staging: "
                + "; ".join(staging_errors)
            )
        desired, messages, dispatch_commands = _stage_materialization(
            staging_root,
            config,
            project,
            options,
            nodes=nodes,
            hybrid_decls=hybrid_decls,
            hybrid_store_names=hybrid_store_names,
            agents=agents,
            effective_locale=effective_locale,
            mcp_found=mcp_found,
            registry_attest=registry_attest,
            published_builds=published_builds,
            materialization_targets=materialization_targets,
            adapter_targets=adapter_targets,
        )
        _commit_transaction_targets(
            transaction_prefix="install",
            project_identity=locking.canonical_project_identity(
                project.path
            ),
            materialization_targets=materialization_targets,
            desired=desired,
            target_preimages=target_preimages,
            expected_generation=expected_generation,
            engine=engine,
            home_lock=home_lock,
        )
        if not dispatch.publish_supported():
            # POSIX-only slice: Windows installs materialize without
            # dispatch records (Windows launchers are a separate task).
            return messages
        try:
            _dispatch_generation, dispatch_warnings = dispatch.publish_project(
                config.path.parent,
                canonical_root=dispatch.canonical_root_for_project(
                    project.path
                ),
                project_alias=project.alias,
                checkout_alias=project.checkout_alias,
                skills=[
                    (node.name, node.resolved.commit) for node in nodes
                ],
                commands=dispatch_commands,
            )
        except dispatch.DispatchPublishError as exc:
            raise InstallError(
                f"{terminal_text(project.alias)}: dispatch publication failed: {exc}"
            ) from exc
        messages.extend(
            f"{project.alias}: {warning}" for warning in dispatch_warnings
        )
        for warning in dispatch.publish_legacy_scopes(
            config.path.parent,
            [
                (
                    os.fspath(entry.path),
                    entry.project_alias or entry.alias,
                    entry.checkout_alias,
                )
                for entry in config.projects.values()
            ],
        ):
            messages.append(f"{project.alias}: {warning}")
        return messages


def _commit_transaction_targets(
    *,
    transaction_prefix: str,
    project_identity: str,
    materialization_targets: tuple[_MaterializationTarget, ...],
    desired: Mapping[tuple[str, str], Path | None],
    target_preimages: Mapping[tuple[str, str], str],
    expected_generation: Mapping[str, str],
    engine: transactions.TransactionEngine,
    home_lock: locking.ManagerHomeLock,
) -> None:
    targets: list[transactions.MutableTarget] = []
    for target in materialization_targets:
        key = _target_key(target)
        wanted = desired[key]
        expected = target_preimages[key]
        if wanted is not None and target.target_class == "20-runtime":
            published_trees.seal_private_runtime(wanted)
        wanted_digest = (
            transactions.ABSENT_DIGEST
            if wanted is None
            else transactions.digest_target(
                wanted,
                kind=target.kind,
            )
        )
        if wanted_digest == expected:
            continue
        targets.append(
            transactions.MutableTarget(
                target_class=target.target_class,
                identifier=target.identifier,
                live_path=target.live_path,
                desired_path=wanted,
                expected_preimage_digest=expected,
                kind=target.kind,
            )
        )
    if not targets:
        return
    identity_hash = hashlib.sha256(
        project_identity.encode("utf-8")
    ).hexdigest()[:16]
    transaction_id = (
        f"{transaction_prefix}-{identity_hash}-{uuid.uuid4().hex}"
    )
    plan = transactions.TransactionPlan(
        transaction_id=transaction_id,
        project_identity=project_identity,
        targets=tuple(targets),
        generation_digests=dict(expected_generation),
    )
    created: list[Path] = []
    committed = False
    try:
        for committed_target in targets:
            if committed_target.desired_path is None:
                if (
                    not committed_target.identifier.startswith("adapter/")
                    and committed_target.target_class != "40-user-bin"
                ):
                    shims.require_real_managed_dir(
                        committed_target.live_path.parent,
                        label="Materialization parent",
                        allow_missing=True,
                    )
                continue
            created.extend(
                _make_missing_directories(
                    committed_target.live_path.parent
                )
            )
        engine.prepare(home_lock, plan)
        engine.commit(home_lock, transaction_id)
        committed = True
    finally:
        if not committed:
            _remove_created_directories(created)


def _stage_materialization(
    staging_root: Path,
    config: GlobalConfig,
    project: ProjectConfig,
    options: InstallOptions,
    *,
    nodes: list[closure.ClosureNode],
    hybrid_decls: list[hybrid.HybridDecl],
    hybrid_store_names: set[str],
    agents: list[str],
    effective_locale: str | None,
    mcp_found: Mapping[str, dict[str, list[str]]],
    registry_attest: Mapping[str, dict[str, object]],
    published_builds: Mapping[str, Mapping[str, _PublishedBuild]],
    materialization_targets: tuple[_MaterializationTarget, ...],
    adapter_targets: tuple[adapters.AdapterTarget, ...],
) -> tuple[
    dict[tuple[str, str], Path | None],
    list[str],
    dict[str, tuple[str, str, str]],
]:
    staged_project = staging_root / "project"
    staged_home = staging_root / "home"
    staged_project.mkdir()
    staged_home.mkdir()
    desired: dict[tuple[str, str], Path | None] = {}
    dispatch_commands: dict[str, tuple[str, str, str]] = {}
    _copy_live_directory(
        project.path / ".agents",
        staged_project / ".agents",
    )
    _copy_live_directory(
        config.path.parent / "hybrid",
        staged_home / "hybrid",
    )
    _copy_live_directory(
        config.path.parent / "runtime",
        staged_home / "runtime",
    )
    published_trees.make_private_writable(staged_home / "runtime")
    discard_staged_context_caches(staged_project / ".agents" / "skills")
    discard_staged_context_caches(hybrid.hybrid_skills_root(staged_home))

    staged_hybrid_store = hybrid.hybrid_skills_root(staged_home)
    final_hybrid_store = hybrid.hybrid_skills_root(config.path.parent)
    final_project_bin = project.path / ".agents" / "bin"
    expected_commands: set[str] = set()
    messages: list[str] = []
    nodes_by_name = {node.name: node for node in nodes}

    for node in nodes:
        plan = SkillPlan(
            decl=node.decl,
            resolved=node.resolved,
            repo=node.repo,
            snapshot=node.snapshot,
            spec=node.spec,
        )
        active_scripts = node.active_commands()
        active_builds = _active_build_command_names(node)
        active = active_scripts | active_builds
        # Exactly the nodes with active script commands own a 20-runtime target;
        # any other staged generation is never published.
        if active_scripts:
            discard_staged_bytecode_caches(staged_home, plan)
        command_names = install_runtime_commands(
            staged_home,
            staged_project / ".agents" / "bin",
            plan,
            only=active_scripts,
            activation_home=config.path.parent,
            activation_bin_dir=final_project_bin,
            command_targets=dispatch_commands,
        )
        provider_builds = dict(published_builds.get(node.name, {}))
        if set(provider_builds) != active_builds:
            raise _concurrent_state_change(
                f"published build set changed before materialization: "
                f"{node.name}"
            )
        marker_builds = {
            name: build.marker
            for name, build in sorted(provider_builds.items())
        }
        build_source_identity: build_source.BuildSourceIdentity | None = None
        for name in sorted(provider_builds):
            published = provider_builds[name]
            external = (
                isinstance(
                    published.marker, install_marker.InstallMarkerBuildV3
                )
                and published.marker.driver
                == build_repository_model.GO_REPOSITORY_V1_DRIVER
            )
            identity: build_source.BuildSourceIdentity | None
            if published.plan is not None:
                if isinstance(
                    published.plan.input, build_metadata.SourceAwareBuildInput
                ):
                    raise InstallError(
                        f"build provider {terminal_text(node.name)}.{terminal_text(name)} selected a receipt-3 "
                        "build input, which the legacy build lane cannot publish"
                    )
                identity = published.plan.input.build_source
            else:
                identity = published.build_source_identity
            if identity is None:
                raise InstallError(
                    f"build provider {terminal_text(node.name)}.{terminal_text(name)} has no source identity"
                )
            if not external and (
                build_source_identity is not None
                and identity != build_source_identity
            ):
                raise InstallError(
                    f"build provider {terminal_text(node.name)} has inconsistent source "
                    "identities"
                )
            if not external:
                build_source_identity = identity
            command = node.spec.commands[name]
            if external:
                assert isinstance(
                    published.marker, install_marker.InstallMarkerBuildV3
                )
                if published.receipt_bytes is None or published.artifact_path is None:
                    raise InstallError(
                        f"external build {terminal_text(node.name)}.{terminal_text(name)} has incomplete publication state"
                    )
                activation = shims.select_external_build_activation(
                    csk_home=config.path.parent,
                    command=command,
                    marker_build=published.marker,
                    receipt_bytes=published.receipt_bytes,
                    artifact_path=published.artifact_path,
                )
            else:
                if (
                    not isinstance(
                        published.marker, install_marker.InstallMarkerBuild
                    )
                    or published.inspection is None
                ):
                    raise InstallError(
                        f"local build {terminal_text(node.name)}.{terminal_text(name)} has incomplete publication state"
                    )
                activation = shims.select_build_activation(
                    csk_home=config.path.parent,
                    command=command,
                    marker_build=published.marker,
                    inspection=published.inspection,
                )
            shims.write_project_build_shim(
                staged_project,
                activation,
                path_entries=_runtime_path_entries(
                    plan,
                    final_project_bin,
                ),
                path_suffix=_runtime_path_suffix(plan),
            )
            previous_dispatch = dispatch_commands.get(name)
            if previous_dispatch is not None and previous_dispatch[0] != node.name:
                raise InstallError(
                    f"Command collision for {terminal_text(name)!r}: exported by "
                    f"{terminal_text(previous_dispatch[0])} and {terminal_text(node.name)}"
                )
            dispatch_commands[name] = (
                node.name,
                str(activation.artifact_path),
                "build",
            )
            command_names.add(name)
        expected_commands.update(command_names)

        marker_activation = {
            "context": node.context_active,
            "commands": sorted(active),
        }
        is_hybrid = node.name in hybrid_store_names
        # Hybrid-store markers are machine-scoped and shared across projects,
        # so per-project requirers are omitted rather than alternating per project.
        requirers = None if is_hybrid else node.consumers()
        if node.context_active and is_hybrid:
            installed = _install_skill_context_to_root(
                staged_hybrid_store,
                plan,
                config.preferred_locale,
                [],
                activation=marker_activation,
                requirers=requirers,
                substituted=node.substituted,
                builds=marker_builds,
                build_source_identity=build_source_identity,
            )
        elif node.context_active:
            installed = _install_skill_context(
                staged_project,
                plan,
                effective_locale,
                agents,
                activation=marker_activation,
                requirers=requirers,
                substituted=node.substituted,
                mcp_servers=mcp_found.get(node.name),
                attestation=registry_attest.get(node.name),
                builds=marker_builds,
                build_source_identity=build_source_identity,
            )
        else:
            installed = _install_marker_only(
                staged_project,
                plan,
                activation=marker_activation,
                requirers=requirers,
                substituted=node.substituted,
                mcp_servers=mcp_found.get(node.name),
                target_root=(
                    staged_hybrid_store if is_hybrid else None
                ),
                attestation=registry_attest.get(node.name),
                builds=marker_builds,
                build_source_identity=build_source_identity,
            )
        suffix = " (hybrid)" if is_hybrid else ""
        messages.append(
            f"{project.alias}: {_node_summary(node)}{suffix} {installed}"
        )
        if options.verbose:
            messages.append(
                f"{project.alias}: {node.name} commit "
                f"{node.resolved.commit}"
            )
            for command_name in sorted(command_names):
                messages.append(
                    f"{project.alias}: {node.name} command "
                    f"{command_name} -> .agents/bin/{command_name}"
                )

    _cleanup_removed_skills(
        staged_project,
        set(nodes_by_name) - hybrid_store_names,
    )
    all_hybrid_names = {item.decl.name for item in hybrid_decls}
    _cleanup_removed_skills_root(
        staged_hybrid_store,
        all_hybrid_names | hybrid_store_names,
    )
    shims.remove_stale_shims(staged_project, expected_commands)
    env_files.write_env_files(staged_project)
    if not any(target.target_class == "55-hook-approvals" for target in materialization_targets):
        # The shell hook treats these fragments as unapproved and still sources
        # them, so an unsafe approval store warns instead of failing the install.
        problem = hook_trust.approval_store_problem(config.path.parent) or "approval state changed"
        messages.append(
            f"{project.alias}: warning: shell_hook_env_unapproved: approvals for .agents/env.sh "
            f"and .agents/env.ps1 were not recorded: {terminal_text(problem)}"
        )
    _prune_staged_runtime(
        config,
        project.path,
        staged_home / "runtime",
        staged_project / ".agents" / "skills",
        staged_hybrid_store,
    )
    desired.update(
        adapters.stage_project_adapter_targets(
            staging_root / "adapters",
            adapter_targets,
            source_roots={
                project.path / ".agents" / "skills": (
                    staged_project / ".agents" / "skills"
                ),
                final_hybrid_store: staged_hybrid_store,
            },
            mode=config.adapter_mode,
        )
    )

    consumer_target = next(
        target
        for target in materialization_targets
        if target.target_class == "90-consumer"
    )
    consumer_path = staged_home / consumers.REGISTRY_NAME
    desired[_target_key(consumer_target)] = consumer_path
    consumer_path.write_bytes(
        consumers.encode_consumers(
            _desired_consumers(
                config.path.parent,
                project.path,
                staged_project / ".agents" / "skills",
            )
        )
    )
    for target in materialization_targets:
        key = _target_key(target)
        if key in desired:
            continue
        if target.target_class == "10-context":
            scope, name = target.identifier.split("/", 1)
            desired[key] = (
                staged_project / ".agents" / "skills" / name
                if scope == "project"
                else staged_hybrid_store / name
            )
        elif target.target_class == "20-runtime":
            name, commit = target.identifier.split("/", 1)
            desired[key] = (
                staged_home / "runtime" / name / commit
            )
        elif target.target_class == "30-shim-canonical":
            desired[key] = shims.shim_path(
                staged_project / ".agents" / "bin",
                target.identifier,
            )
        elif target.target_class == "50-env-file":
            desired[key] = (
                staged_project / ".agents" / target.identifier
            )
        elif target.target_class == "55-hook-approvals":
            staged_approvals = staged_home / hook_trust.STATE_FILE
            hook_trust.stage_manager_records(config.path.parent, project.path, staged_project, staged_approvals)
            desired[key] = staged_approvals
        elif target.target_class == "80-removal":
            desired[key] = None
        else:
            raise AssertionError(
                "materialization target has no staged state: "
                f"{target.target_class}/{target.identifier}"
            )
    return desired, messages, dispatch_commands


def _copy_live_directory(source: Path, destination: Path) -> None:
    try:
        info = source.lstat()
    except FileNotFoundError:
        destination.mkdir(parents=True)
        return
    if not stat.S_ISDIR(info.st_mode) or source.is_symlink():
        raise InstallError(
            f"managed materialization root is not a real directory: "
            f"{terminal_text(source)}"
        )
    shutil.copytree(source, destination, symlinks=True)


def _make_missing_directories(path: Path) -> list[Path]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        parent = path.parent
        created = (
            _make_missing_directories(parent)
            if parent != path
            else []
        )
        try:
            path.mkdir(mode=0o755)
        except FileExistsError:
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
                raise InstallError(
                    f"materialization parent is not a real directory: "
                    f"{terminal_text(path)}"
                )
            return created
        return [*created, path]
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
        raise InstallError(
            f"materialization parent is not a real directory: {terminal_text(path)}"
        )
    return []


def _remove_created_directories(created: list[Path]) -> None:
    for path in reversed(created):
        try:
            path.rmdir()
        except OSError:
            pass


def _marker_references(
    skills_root: Path,
    *,
    only: set[str] | None = None,
) -> set[tuple[str, str]]:
    references: set[tuple[str, str]] = set()
    if not skills_root.exists():
        return references
    for marker_path in skills_root.glob("*/.csk-install.json"):
        if only is not None and marker_path.parent.name not in only:
            continue
        marker = _read_marker(marker_path)
        if marker is None:
            continue
        name = marker.get("name")
        commit = marker.get("commit")
        if isinstance(name, str) and isinstance(commit, str):
            references.add((name, commit))
    return references


def _desired_consumers(
    csk_home: Path,
    project_root: Path,
    staged_project_skills: Path,
) -> list[Path]:
    current = project_root.resolve()
    desired: set[Path] = set()
    for candidate in consumers.load_consumers(csk_home):
        resolved = candidate.resolve()
        if resolved == current:
            continue
        if (
            resolved.exists()
            and _marker_references(
                resolved / ".agents" / "skills"
            )
        ):
            desired.add(resolved)
    if _marker_references(staged_project_skills):
        desired.add(current)
    return sorted(desired, key=lambda path: str(path).encode("utf-8"))


def _prune_staged_runtime(
    config: GlobalConfig,
    project_root: Path,
    staged_runtime: Path,
    staged_project_skills: Path,
    staged_hybrid_skills: Path,
) -> None:
    references = _marker_references(
        config.path.parent / "global" / "skills"
    )
    references.update(_marker_references(staged_hybrid_skills))
    references.update(_marker_references(staged_project_skills))
    current = project_root.resolve()
    seen_projects = {current}
    for configured in config.projects.values():
        resolved = configured.path.resolve()
        if resolved in seen_projects:
            continue
        seen_projects.add(resolved)
        references.update(
            _marker_references(
                resolved / ".agents" / "skills"
            )
        )
    for consumer in consumers.load_consumers(config.path.parent):
        resolved = consumer.resolve()
        if resolved in seen_projects or not resolved.exists():
            continue
        seen_projects.add(resolved)
        references.update(
            _marker_references(
                resolved / ".agents" / "skills"
            )
        )
    if not staged_runtime.exists():
        return
    for skill_dir in list(staged_runtime.iterdir()):
        if not skill_dir.is_dir() or skill_dir.is_symlink():
            continue
        for commit_dir in list(skill_dir.iterdir()):
            if (
                commit_dir.is_dir()
                and not commit_dir.is_symlink()
                and (skill_dir.name, commit_dir.name) not in references
            ):
                shutil.rmtree(commit_dir)
        if not any(skill_dir.iterdir()):
            skill_dir.rmdir()


def _migration_warnings(project_alias: str, plans: list[SkillPlan]) -> list[str]:
    warnings: list[str] = []
    for plan in plans:
        if any(dependency.type == "skill" for dependency in plan.spec.dependencies.values()):
            warnings.append(
                f"{project_alias}: {plan.decl.name} uses dependencies.commands with type 'skill'; "
                "migrate to agent-skill.json schema v4 dependencies.skills"
            )
    return warnings


def _build_plans(
    config: GlobalConfig,
    project_manifest: manifest.ProjectManifest,
    *,
    use_cache: bool = True,
    stack: ExitStack | None = None,
) -> list[SkillPlan]:
    plans: list[SkillPlan] = []
    for decl in project_manifest.skills:
        repo = _ensure_skill_repo(
            config, decl, use_persistent_clone=use_cache, stack=stack, base=project_manifest.path.parent,
        )
        resolved = git_ops.resolve_ref(repo, decl.ref.kind, decl.ref.value)
        if use_cache:
            snap = snapshot.get_snapshot(config.path.parent, decl.source, repo, resolved.commit)
        else:
            if stack is None:
                raise InstallError("dry-run snapshot planning requires an ExitStack")
            tmp_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="csk-dry-run-snapshot-")))
            snap = tmp_root / decl.source
            git_ops.archive(repo, resolved.commit, snap)
        if git_ops.repository_has_submodules(snap):
            raise InstallError(f"Submodules are unsupported in MVP: {terminal_text(decl.source)}")
        try:
            spec = skillspec.load_skill_spec(snap)
        except skillspec.SkillSpecError as exc:
            raise InstallError(
                f"Invalid skill manifest for {terminal_text(decl.name)} "
                f"{terminal_text(resolved.kind)} {terminal_text(resolved.ref)}: {exc}"
            ) from exc
        plans.append(SkillPlan(decl=decl, resolved=resolved, repo=repo, snapshot=snap, spec=spec))
    return plans


def _ensure_skill_repo(
    config: GlobalConfig,
    decl: manifest.SkillDecl,
    *,
    use_persistent_clone: bool,
    stack: ExitStack | None,
    base: Path | None = None,
) -> Path:
    """Locate or acquire a declared clone; ``base`` anchors relative local paths."""
    repo = config.skills_root / decl.source
    if decl.git is not None:
        closure._gate_source(config, decl.name, decl.git, "declared skill")
    declared = None if decl.git is None else git_ops.declared_fetch_url(decl.git, base)
    if repo.exists():
        if not (repo / ".git").exists():
            raise InstallError(f"Local skill path exists but is not a git repository: {terminal_text(repo)}")
        git_ops.ensure_git_repo(repo)
        source = git_ops.validate_repo_source(repo, declared)
        if decl.git is None and source is not None:
            closure._gate_source(config, decl.name, source.stored_url, "declared skill")
        return repo
    if not decl.git or declared is None:
        raise InstallError(f"Skill repository not found for {terminal_text(decl.name)}: {terminal_text(repo)}")
    if use_persistent_clone:
        try:
            git_ops.clone_repo(declared, repo)
        except git_ops.GitError as exc:
            raise InstallError(f"Failed to clone {terminal_text(decl.name)} from {terminal_text(decl.git)}: {exc}") from exc
        return repo
    if stack is None:
        raise InstallError("dry-run source cloning requires an ExitStack")
    tmp_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="csk-dry-run-source-")))
    tmp_repo = tmp_root / decl.source
    try:
        git_ops.clone_repo(declared, tmp_repo)
    except git_ops.GitError as exc:
        raise InstallError(f"Failed to clone {terminal_text(decl.name)} from {terminal_text(decl.git)}: {exc}") from exc
    return tmp_repo


def _detect_command_collisions(plans: list[SkillPlan]) -> None:
    owners: dict[str, str] = {}
    for plan in plans:
        for command in plan.spec.commands.values():
            if command.type != "script":
                continue
            previous = owners.get(command.name)
            if previous:
                raise InstallError(
                    f"Command collision for {terminal_text(command.name)!r}: exported by {terminal_text(previous)} and {terminal_text(plan.decl.name)}"
                )
            owners[command.name] = plan.decl.name


def _check_dependencies(plans: list[SkillPlan]) -> None:
    # System commands are NOT re-checked here: the one aggregate check ran
    # at closure resolution (closure.build_closure), before this point.
    _check_skill_command_dependencies(plans)


def _check_skill_command_dependencies(plans: list[SkillPlan]) -> None:
    errors: list[str] = []
    for plan in plans:
        errors.extend(skill_command_dependency_errors(plan, plans))
    if errors:
        raise InstallError("; ".join(errors))


def skill_command_dependency_errors(plan: SkillPlan, plans: list[SkillPlan]) -> list[str]:
    by_skill = {candidate.decl.name: candidate for candidate in plans}
    errors: list[str] = []
    for dependency in plan.spec.dependencies.values():
        if dependency.type != "skill":
            continue
        if not dependency.skill or not dependency.command:
            errors.append(f"Invalid skill dependency for {terminal_text(plan.decl.name)}: {terminal_text(dependency.name)}")
            continue
        provider = by_skill.get(dependency.skill)
        if provider is None:
            hint = f" Hint: {terminal_text(dependency.hint)}" if dependency.hint else ""
            errors.append(
                f"Missing skill dependency {terminal_text(dependency.skill)!r} for {terminal_text(plan.decl.name)}; "
                f"add {terminal_text(dependency.skill)} to Skillfile.json.{hint}"
            )
            continue
        provided = provider.spec.commands.get(dependency.command)
        if provided is None or provided.type != "script":
            errors.append(
                f"Skill dependency {terminal_text(plan.decl.name)} requires {terminal_text(dependency.skill)}.{terminal_text(dependency.command)}, "
                f"but {terminal_text(dependency.skill)} does not export a script command named {terminal_text(dependency.command)!r}"
            )
    return errors


def _registry_snapshots(
    config: GlobalConfig, *, read_only: bool, unreachable: set[str]
) -> tuple[set[str], list[str]]:
    def fetch_snapshot(url: str) -> dict[str, Any]:
        try:
            return audit_registry.http_get_snapshot(url)
        except audit_registry.RegistryError:
            unreachable.add(url)
            raise

    return audit_registry.check_snapshots(
        config.trusted_registries(),
        config.path.parent / "state" / "registry",
        fetch_snapshot=fetch_snapshot,
        now=time.time(),
        max_age_seconds=config.audit.snapshot_max_age_seconds,
        clock_skew_seconds=config.audit.snapshot_clock_skew_seconds,
        read_only=read_only,
    )


def _registry_outage_notice(
    config: GlobalConfig, unreachable: set[str], without_evidence: Iterable[str]
) -> InstallPostureError | None:
    if not unreachable:
        return None
    registries = sorted(
        f"{terminal_text(reg.name)} ({terminal_text(reg.url)})"
        for reg in config.trusted_registries() if reg.url in unreachable
    )
    artifacts = ", ".join(sorted({terminal_text(name) for name in without_evidence})) or "none"
    return InstallPostureError(
        "registry_unreachable_during_install",
        f"{', '.join(registries)}; artifacts without registry evidence: {artifacts}",
    )


def update_registry_posture(config: GlobalConfig, artifacts: Iterable[str]) -> list[str]:
    """Check snapshot availability for a fetch-only operation without touching machine state."""
    artifact_names = tuple(artifacts)
    registries = config.trusted_registries()
    if not artifact_names or not registries:
        return []
    unreachable: set[str] = set()
    excluded, warnings = _registry_snapshots(config, read_only=True, unreachable=unreachable)
    notice = _registry_outage_notice(config, unreachable, artifact_names)
    if notice and config.security_posture == "hardened":
        raise notice
    if all(reg.url in excluded for reg in registries):
        raise InstallError("every trusted audit registry served a tampered snapshot")
    messages = [f"registry: {terminal_text(warning)}" for warning in warnings]
    if notice:
        messages.append(f"warning: {notice}")
    return messages


def _check_audit_registries(
    plans: list[SkillPlan],
    config: GlobalConfig,
    result: _MessageResult,
    *,
    alias: str,
    read_only: bool = False,
) -> dict[str, dict[str, object]]:
    """Resolve each skill against trusted audit registries (RFC 0008).

    A verified revocation denies the install. An unknown artifact is advisory
    at this stage. Returns the authorizing attestation per skill for the
    marker.
    """
    registries = config.trusted_registries()
    if not registries:
        return {}
    strict = config.audit.registry_policy == "strict"
    cache_dir = config.path.parent / "cache" / "registry"
    state_dir = config.path.parent / "state" / "registry"
    if not read_only:
        try:
            audit_registry.migrate_snapshot_states(cache_dir, state_dir)
        except audit_registry.RegistryError as exc:
            raise InstallError(
                f"audit registry rollback state migration failed: {terminal_text(exc)}"
            ) from exc
    unreachable: set[str] = set()
    unavailable, snapshot_warnings = _registry_snapshots(
        config, read_only=read_only, unreachable=unreachable
    )
    for warning in snapshot_warnings:
        result.messages.append(f"{terminal_text(alias)}: registry: {terminal_text(warning)}")
    registries = tuple(r for r in registries if r.url not in unavailable)
    if not registries:
        # Every trusted registry served a tampered snapshot; refuse to proceed.
        raise InstallError("every trusted audit registry served a tampered snapshot")
    fetch = audit_registry.make_http_fetch(
        cache_dir,
        ttl_seconds=config.audit.cache_ttl_seconds,
        grace_seconds=config.audit.offline_grace_seconds,
        read_only=read_only,
    )
    attestations: dict[str, dict[str, object]] = {}
    errors: list[str] = []
    without_evidence: list[str] = []
    for plan in plans:
        identity = source_identity_mod.canonical_source_identity(plan.decl.git) if plan.decl.git else None
        if identity is None:
            without_evidence.append(f"{plan.decl.name}@{plan.resolved.commit}")
            continue
        content_hash = hashing.content_sha256(plan.snapshot)
        resolution = audit_registry.resolve(
            registries,
            source_identity=identity,
            commit=plan.resolved.commit,
            content_sha256=content_hash,
            fetch=fetch,
        )
        unreachable.update(resolution.unreachable_urls)
        if resolution.attestation is None:
            without_evidence.append(f"{plan.decl.name}@{plan.resolved.commit}")
        for warning in resolution.warnings:
            result.messages.append(f"{terminal_text(alias)}: registry: {terminal_text(warning)}")
        if resolution.result == audit_registry.RESULT_REVOKED:
            registry = resolution.attestation.registry if resolution.attestation else "a trusted registry"
            errors.append(f"{terminal_text(plan.decl.name)} is revoked by {terminal_text(registry)}")
            continue
        if resolution.result == audit_registry.RESULT_DEPRECATED:
            result.messages.append(f"{terminal_text(alias)}: registry: {terminal_text(plan.decl.name)} is marked deprecated")
        if strict and resolution.result == audit_registry.RESULT_UNKNOWN:
            errors.append(
                f"{terminal_text(plan.decl.name)} is not audited by any trusted registry (registry_policy is strict)"
            )
            continue
        if resolution.attestation is not None:
            att = resolution.attestation
            attestations[plan.decl.name] = {
                "registry": att.registry,
                "status": att.status,
                "key_id": att.key_id,
            }
    notice = _registry_outage_notice(config, unreachable, without_evidence)
    if notice:
        if config.security_posture == "hardened":
            errors.append(str(notice))
        else:
            result.messages.append(f"{terminal_text(alias)}: warning: {notice}")
    if errors:
        raise InstallError("; ".join(errors))
    return attestations


def _check_mcp_servers(
    plans: list[SkillPlan], project_root: Path, agents: list[str], *, alias: str = ""
) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """Verify declared MCP servers against the target agent environments.

    Returns, per skill, the agents where each declared server was found, plus
    warnings for servers that are configured but statically unlikely to run:
    a stdio command missing from PATH, or a project-only declaration that the
    agent holds pending until the checkout is trusted.
    Raises InstallError when a requirement is not satisfied.
    """
    prefix = f"{terminal_text(alias)}: " if alias else ""
    found: dict[str, dict[str, list[str]]] = {}
    errors: list[str] = []
    warnings: list[str] = []
    for plan in plans:
        if not plan.spec.mcp_servers:
            continue
        per_skill: dict[str, list[str]] = {}
        for requirement in plan.spec.mcp_servers.values():
            resolution = mcp_configs.resolve_server(project_root, agents, requirement.name)
            available = sorted(agent for agent, ok in resolution.items() if ok)
            per_skill[requirement.name] = available
            if requirement.required_in == "all":
                missing = sorted(agent for agent, ok in resolution.items() if not ok)
                if missing:
                    errors.append(
                        f"MCP server {terminal_text(requirement.name)!r} required by {terminal_text(plan.decl.name)} is not configured "
                        f"for agent(s): {terminal_text(', '.join(missing))}. Hint: {terminal_text(requirement.hint)}"
                    )
            elif not available:
                errors.append(
                    f"MCP server {terminal_text(requirement.name)!r} required by {terminal_text(plan.decl.name)} is not configured "
                    f"in any target agent environment. Hint: {terminal_text(requirement.hint)}"
                )
            for agent, command in sorted(
                mcp_configs.missing_stdio_commands(project_root, available, requirement.name).items()
            ):
                warnings.append(
                    f"{prefix}MCP server {terminal_text(requirement.name)!r} for {terminal_text(agent)} runs {terminal_text(command)!r}, "
                    "which is not on PATH"
                )
            trust_gated = sorted(
                agent
                for agent in available
                if requirement.name in mcp_configs.project_only_servers(project_root, agent)
            )
            if trust_gated:
                warnings.append(
                    f"{prefix}MCP server {terminal_text(requirement.name)!r} is declared only in project-level "
                    f"config for {terminal_text(', '.join(trust_gated))}; agents keep project servers pending "
                    "until the checkout is trusted"
                )
        found[plan.decl.name] = per_skill
    if errors:
        raise InstallError("; ".join(errors))
    return found, warnings


def _system_dependencies(plan: SkillPlan) -> list[CommandSpec]:
    legacy = [command for command in plan.spec.commands.values() if command.type == "system"]
    explicit = [
        CommandSpec(
            name=dependency.name,
            type="system",
            command=dependency.command,
            hint=dependency.hint,
            source=dependency.source,
        )
        for dependency in plan.spec.dependencies.values()
        if dependency.type == "system"
    ]
    return legacy + explicit


def _dedupe_path_candidates(candidates: list[Path]) -> tuple[Path, ...]:
    entries: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(candidate))
        if key in seen:
            continue
        seen.add(key)
        entries.append(candidate)
    return tuple(entries)


def _runtime_path_entries(plan: SkillPlan, bin_dir: Path) -> tuple[Path, ...]:
    """Derive the manager-owned launcher PATH prefix.

    The prefix holds only the skill's own bin directory and the manager
    interpreter's directory. It never depends on manifest content: no
    dependency name or command can add, remove, or reorder an entry here.
    The plan parameter stays so every publication site keeps one call shape.
    """

    candidates = [bin_dir.absolute()]
    if sys.executable:
        candidates.append(Path(sys.executable).resolve().parent)
    return _dedupe_path_candidates(candidates)


def _system_resolution_remedy(error: ToolResolutionError, *, absolute: bool) -> str:
    excluded = next((item for item in error.rejections if item.reason == "excluded"), None)
    nonexecutable = next((item for item in error.rejections if item.reason == "not_executable"), None)
    if excluded is not None:
        repair = (
            "move the executable outside those trees and change the command declaration "
            "to its new absolute path or a bare name on PATH; changing PATH alone "
            "does not repair an absolute declaration"
            if absolute else
            "install the real executable in an absolute PATH directory outside those trees"
        )
        return (
            f"candidate crosses an excluded csk shim tree: {str(excluded.path)!r}. "
            "Excluded locations for csk shims are .agents/bin, the csk global/bin tree and directories marked by "
            ".csk-managed.json, including unrelated tools beside that marker and descendants. "
            f"remediation: {repair}; the entire symlink chain must also stay outside "
            "those trees. Then rerun the same command"
        )
    if nonexecutable is not None:
        return (
            f"regular file is not executable: {str(nonexecutable.path)!r}. "
            "remediation: make that file executable or reinstall a working executable "
            "at that path; then rerun the same command"
        )
    placement = "at the declared absolute path" if absolute else "in an absolute directory on PATH"
    if any(item.reason == "unusable" for item in error.rejections):
        return (
            "no usable regular executable could be resolved (a candidate or its path "
            "could not be read or was not a valid executable chain). "
            f"remediation: repair or replace the executable {placement}; then rerun the same command"
        )
    return (
        f"executable not found. remediation: install the executable {placement}; "
        "then rerun the same command"
    )


def _runtime_path_suffix(plan: SkillPlan) -> tuple[Path, ...]:
    """Derive the launcher PATH suffix from declared system dependencies.

    Each dependency directory is resolved through the manager's own
    resolver, which refuses shim directories and symlink chains through
    them. Launchers append the suffix after the inherited PATH, so it
    fills gaps for minimal-PATH launches without outranking the caller.
    """

    candidates: list[Path] = []
    for dependency in _system_dependencies(plan):
        if not dependency.command:
            continue
        command_path = Path(dependency.command)
        try:
            executable = resolve_tool(
                command_path.name if command_path.is_absolute() else dependency.command,
                executable=dependency.command if command_path.is_absolute() else None,
                diagnostics=True,
            )
        except (FileNotFoundError, ValueError) as exc:
            if isinstance(exc, ToolResolutionError):
                detail = _system_resolution_remedy(exc, absolute=command_path.is_absolute())
            elif isinstance(exc, ValueError):
                detail = (
                    "invalid command declaration. remediation: change the declaration to "
                    "a bare command name or an absolute path to the executable; "
                    "then rerun the same command"
                )
            else:
                detail = str(exc)
            raise InstallError(
                f"Cannot resolve system command {terminal_text(dependency.command)!r} "
                f"for {terminal_text(plan.decl.name)}: {terminal_text(detail)}"
            ) from exc
        candidates.append(Path(executable).parent)
    return _dedupe_path_candidates(candidates)


def _validate_skills(
    plans: list[SkillPlan], effective_locale: str | None
) -> list[tuple[SkillPlan, skillcheck.ValidationIssue]]:
    issues: list[tuple[SkillPlan, skillcheck.ValidationIssue]] = []
    for plan in plans:
        for issue in skillcheck.validate_skill(
            plan.snapshot, locale_value=effective_locale, check_dependency_urls=False
        ):
            issues.append((plan, issue))
    return issues


def _skill_validation_warnings(
    project_alias: str, issues: list[tuple[SkillPlan, skillcheck.ValidationIssue]]
) -> list[str]:
    warnings: list[str] = []
    for plan, issue in issues:
        if issue.severity == "warning":
            warnings.append(
                f"{project_alias}: {plan.decl.name}: {skillcheck.format_issue(issue)}"
            )
    return warnings


def _check_skill_validation_errors(issues: list[tuple[SkillPlan, skillcheck.ValidationIssue]]) -> None:
    errors: list[str] = []
    for plan, issue in issues:
        if issue.severity == "error":
            errors.append(f"{terminal_text(plan.decl.name)}: {terminal_text(issue.message)}")
    if errors:
        raise InstallError("; ".join(errors))


def _check_moved_tags_strict(skills_dir: Path, plans: list[SkillPlan]) -> None:
    warnings = _moved_tag_warnings(skills_dir, plans)
    if warnings:
        raise InstallError("moved_tag: " + "; ".join(warnings))


def _moved_tag_warnings(skills_dir: Path, plans: list[SkillPlan]) -> list[str]:
    warnings: list[str] = []
    for plan in plans:
        if plan.resolved.kind != "tag":
            continue
        marker = _read_marker(skills_dir / plan.decl.name / ".csk-install.json")
        if not marker:
            continue
        if (
            marker.get("ref_kind") == "tag"
            and marker.get("ref") == plan.resolved.ref
            and marker.get("commit") != plan.resolved.commit
        ):
            warnings.append(
                f"Moved tag for {terminal_text(plan.decl.name)}: {terminal_text(plan.resolved.ref)} "
                f"{terminal_text(marker.get('commit'))} -> {terminal_text(plan.resolved.commit)}"
            )
    return warnings


def discard_staged_context_caches(skills_root: Path) -> None:
    """Keep live contexts' bytecode caches out of their private staged copies.

    Staging copies the live contexts and keeps a current one as its desired
    state, so without this a tolerated cache would be republished, and copied
    into adapter mirrors. A copy whose cache cannot be removed (for example a
    read-only ``__pycache__``) is set aside and rebuilt from its snapshot.
    The live context keeps its bytes until replaced; nothing live is chmodded.
    """
    try:
        children = sorted(skills_root.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return
    for child in children:
        if child.name.startswith("."):
            continue
        published_trees.discard_private_context_caches(child)
        try:
            clean = not published_trees.regenerable_bytecode_caches(
                child, published_trees.context_inventory(child)
            )
        except OSError:
            clean = False
        if not clean:
            # Fail closed: the context is rebuilt from its snapshot instead of
            # republishing the cache.
            _set_aside_unclean_copy(child)


def _set_aside_unclean_copy(path: Path) -> None:
    """Move a private staged copy that still holds a cache out of the desired tree.

    The rename stays within the copy's private staging parent, so it needs no
    mode change; the staging root's cleanup removes the copy later.
    """
    aside = path.parent / f".{path.name}.unclean-{os.getpid()}"
    index = 0
    while aside.exists() or aside.is_symlink():
        index += 1
        aside = path.parent / f".{path.name}.unclean-{os.getpid()}-{index}"
    path.rename(aside)


def discard_staged_bytecode_caches(staged_home: Path, plan: SkillPlan) -> None:
    """Keep a live generation's bytecode cache out of its private staged copy.

    Staging copies the live runtime store and reuses a complete generation, so
    without this a tolerated cache would be sealed into the new generation.
    The live generation keeps its bytes until the transaction replaces it.
    """
    staged = shims.runtime_directory(staged_home, plan.decl.name, plan.resolved.commit)
    try:
        if not stat.S_ISDIR(staged.lstat().st_mode):
            return
    except FileNotFoundError:
        # A new generation is built from its snapshot and carries no cache.
        return
    inventory = published_trees.runtime_inventory(plan.snapshot)
    published_trees.discard_private_bytecode_caches(staged, inventory)
    try:
        clean = not published_trees.regenerable_bytecode_caches(staged, inventory)
    except OSError:
        clean = False
    if not clean:
        # Fail closed, as for contexts: never seal a cache into a republished
        # generation; install_runtime_roots rebuilds it from the snapshot.
        _set_aside_unclean_copy(staged)


def install_runtime_commands(
    csk_home: Path,
    bin_dir: Path,
    plan: SkillPlan,
    *,
    only: set[str] | None = None,
    activation_home: Path | None = None,
    activation_bin_dir: Path | None = None,
    command_targets: dict[str, tuple[str, str, str]] | None = None,
) -> set[str]:
    commands: set[str] = set()
    # Fail closed at the single shim publication point. A manager that does not
    # implement the selected script execution policy must never publish the
    # command's shim, not even declared-only.
    rejection = skillspec.script_execution_policy_rejection(plan.spec)
    if rejection is not None:
        raise InstallError(f"{terminal_text(plan.decl.name)}: {terminal_text(rejection)}")
    final_home = csk_home if activation_home is None else activation_home
    final_bin = bin_dir if activation_bin_dir is None else activation_bin_dir
    path_entries = _runtime_path_entries(plan, final_bin)
    path_suffix = _runtime_path_suffix(plan)
    active_scripts = tuple(
        command
        for command in plan.spec.commands.values()
        if command.type == "script" and (only is None or command.name in only)
    )
    if plan.spec.runtime_roots:
        shims.install_runtime_roots(
            csk_home=csk_home,
            skill_name=plan.decl.name,
            commit=plan.resolved.commit,
            snapshot=plan.snapshot,
            runtime_roots=plan.spec.runtime_roots,
            required_commands=active_scripts,
        )
    for command in active_scripts:
        if plan.spec.runtime_roots:
            runtime_path = shims.runtime_root_command_path(
                csk_home=csk_home,
                skill_name=plan.decl.name,
                commit=plan.resolved.commit,
                command=command,
            )
        else:
            runtime_path = shims.install_runtime_command(
                csk_home=csk_home,
                skill_name=plan.decl.name,
                commit=plan.resolved.commit,
                snapshot=plan.snapshot,
                command=command,
            )
        if activation_home is not None:
            runtime_path = final_home / runtime_path.relative_to(csk_home)
        if command_targets is not None:
            previous = command_targets.get(command.name)
            if previous is not None and previous[0] != plan.decl.name:
                raise InstallError(
                    f"Command collision for {terminal_text(command.name)!r}: exported by "
                    f"{terminal_text(previous[0])} and {terminal_text(plan.decl.name)}"
                )
            command_targets[command.name] = (
                plan.decl.name,
                str(runtime_path),
                "script",
            )
        shims.write_bin_shim(
            bin_dir,
            command.name,
            runtime_path,
            path_entries=path_entries,
            path_suffix=path_suffix,
        )
        commands.add(command.name)
    return commands


def _install_skill_context(
    project_root: Path,
    plan: SkillPlan,
    effective_locale: str | None,
    agents: list[str],
    *,
    activation: dict[str, object] | None = None,
    requirers: list[str] | None = None,
    substituted: str | None = None,
    mcp_servers: dict[str, list[str]] | None = None,
    attestation: dict[str, object] | None = None,
    builds: Mapping[str, install_marker.MarkerBuild] | None = None,
    build_source_identity: build_source.BuildSourceIdentity | None = None,
) -> str:
    return _install_skill_context_to_root(
        project_root / ".agents" / "skills",
        plan,
        effective_locale,
        agents,
        activation=activation,
        requirers=requirers,
        substituted=substituted,
        mcp_servers=mcp_servers,
        attestation=attestation,
        builds=builds,
        build_source_identity=build_source_identity,
    )


def _install_skill_context_to_root(
    target_root: Path,
    plan: SkillPlan,
    effective_locale: str | None,
    agents: list[str],
    *,
    activation: dict[str, object] | None = None,
    requirers: list[str] | None = None,
    substituted: str | None = None,
    mcp_servers: dict[str, list[str]] | None = None,
    attestation: dict[str, object] | None = None,
    builds: Mapping[str, install_marker.MarkerBuild] | None = None,
    build_source_identity: build_source.BuildSourceIdentity | None = None,
) -> str:
    target = target_root / plan.decl.name
    marker = _read_marker(target / ".csk-install.json")
    if _marker_is_current(
        marker,
        target,
        plan,
        effective_locale,
        agents,
        activation=activation,
        requirers=requirers,
        substituted=substituted,
        mcp_servers=mcp_servers,
        attestation=attestation,
        builds=builds,
        build_source_identity=build_source_identity,
    ):
        return "up-to-date"

    tmp = target.parent / f".{plan.decl.name}.tmp-{os.getpid()}"
    if tmp.exists():
        shutil.rmtree(tmp)
    include_scripts = not plan.spec.commands and (plan.snapshot / "scripts").exists()
    files = whitelist.copy_context(
        plan.snapshot,
        tmp,
        include_scripts=include_scripts,
        exclude_roots=plan.spec.runtime_roots,
        build_roots=plan.spec.build_roots,
    )
    locale.render_locale(
        plan.snapshot,
        tmp,
        effective_locale,
        exclude_roots=plan.spec.build_roots,
    )
    content_hash = hashing.content_sha256(tmp)
    marker_data = _marker_payload(
        plan,
        effective_locale,
        agents,
        content_hash=content_hash,
        files=files,
        activation=activation,
        requirers=requirers,
        substituted=substituted,
        mcp_servers=mcp_servers,
        attestation=attestation,
        builds=builds,
        build_source_identity=build_source_identity,
    )
    (tmp / ".csk-install.json").write_bytes(install_marker.serialize_install_marker(marker_data))
    _replace_dir(tmp, target)
    return "installed"


def _install_marker_only(
    project_root: Path,
    plan: SkillPlan,
    *,
    activation: dict[str, object],
    requirers: list[str] | None,
    substituted: str | None,
    mcp_servers: dict[str, list[str]] | None = None,
    target_root: Path | None = None,
    attestation: dict[str, object] | None = None,
    builds: Mapping[str, install_marker.MarkerBuild] | None = None,
    build_source_identity: build_source.BuildSourceIdentity | None = None,
) -> str:
    """Record a runtime-only or context-less node without agent prompt files.

    The marker directory keeps the runtime store referenced by GC and the
    closure auditable offline; adapters never mirror it.
    """
    if target_root is None:
        target_root = project_root / ".agents" / "skills"
    target = target_root / plan.decl.name
    marker = _read_marker(target / ".csk-install.json")
    if _marker_is_current(
        marker,
        target,
        plan,
        None,
        [],
        activation=activation,
        requirers=requirers,
        substituted=substituted,
        mcp_servers=mcp_servers,
        attestation=attestation,
        builds=builds,
        build_source_identity=build_source_identity,
    ):
        return "up-to-date"

    tmp = target_root / f".{plan.decl.name}.tmp-{os.getpid()}"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    content_hash = hashing.content_sha256(tmp)
    marker_data = _marker_payload(
        plan,
        None,
        [],
        content_hash=content_hash,
        files=[],
        activation=activation,
        requirers=requirers,
        substituted=substituted,
        mcp_servers=mcp_servers,
        attestation=attestation,
        builds=builds,
        build_source_identity=build_source_identity,
    )
    (tmp / ".csk-install.json").write_bytes(install_marker.serialize_install_marker(marker_data))
    _replace_dir(tmp, target)
    return "installed"


def _coerce_marker_activation(
    activation: dict[str, object] | None,
) -> install_marker.MarkerActivation | None:
    if activation is None:
        return None
    activation_commands = activation.get("commands", [])
    if not isinstance(activation_commands, list) or not all(
        isinstance(command, str) for command in activation_commands
    ):
        raise InstallError("marker activation.commands must be a list of strings")
    context = activation.get("context")
    if not isinstance(context, bool):
        raise InstallError("marker activation.context must be a boolean")
    return install_marker.MarkerActivation(
        context=context,
        commands=tuple(sorted(set(activation_commands))),
    )


def _coerce_marker_attestation(
    attestation: dict[str, object] | None,
) -> install_marker.MarkerAttestation | None:
    if attestation is None:
        return None
    registry = attestation.get("registry")
    status = attestation.get("status")
    key_id = attestation.get("key_id")
    if (
        not isinstance(registry, str)
        or not isinstance(status, str)
        or (key_id is not None and not isinstance(key_id, str))
    ):
        raise InstallError("marker attestation is invalid")
    return install_marker.MarkerAttestation(
        registry=registry,
        status=status,
        key_id=key_id,
    )


def _normalize_marker_builds_v3(
    builds: Mapping[str, install_marker.MarkerBuild] | None,
) -> dict[str, install_marker.InstallMarkerBuildV3]:
    marker_builds: dict[str, install_marker.InstallMarkerBuildV3] = {}
    for name, build in (builds or {}).items():
        if isinstance(build, install_marker.InstallMarkerBuildV3):
            marker_builds[name] = build
        else:
            marker_builds[name] = install_marker.InstallMarkerBuildV3(
                driver=build.driver,
                receipt_schema_version=1,
                execution_policy=build_metadata.PORTABLE_EXECUTION_POLICY,
                cache_key=build.cache_key,
                receipt_sha256=build.receipt_sha256,
                artifact_sha256=build.artifact_sha256,
                artifact_path=build.artifact_path,
            )
    return marker_builds


def _normalize_marker_builds_v2(
    builds: Mapping[str, install_marker.MarkerBuild] | None,
) -> dict[str, install_marker.InstallMarkerBuild]:
    local_builds = {
        name: build
        for name, build in (builds or {}).items()
        if isinstance(build, install_marker.InstallMarkerBuild)
    }
    if len(local_builds) != len(builds or {}):
        raise InstallError("external marker state requires skill schema 7 or newer")
    return local_builds


def _expected_marker_builds_json(
    schema_version: int,
    builds: Mapping[str, install_marker.MarkerBuild] | None,
) -> dict[str, dict[str, Any]]:
    if schema_version >= 7:
        v3_builds = _normalize_marker_builds_v3(builds)
        return {name: v3_builds[name].to_json() for name in sorted(v3_builds)}
    v2_builds = _normalize_marker_builds_v2(builds)
    return {name: v2_builds[name].to_json() for name in sorted(v2_builds)}


def _expected_legacy_marker_closure(
    *,
    name: str,
    decl: manifest.SkillDecl,
    resolved: git_ops.ResolvedRef,
    spec: skillspec.SkillSpec,
    locale_value: str | None,
    agents: Sequence[str],
    activation: install_marker.MarkerActivation | None,
    requirers: Sequence[str] | None,
    substituted: str | None,
) -> install_marker.LegacyMarkerClosure:
    return install_marker.LegacyMarkerClosure(
        name=name,
        source=decl.source,
        ref_kind=resolved.kind,
        ref=resolved.ref,
        commit=resolved.commit,
        git=decl.git,
        locale=locale_value,
        agents=tuple(agents),
        commands=tuple(
            command.name
            for command in spec.commands.values()
            if command.type in {"script", "build"}
        ),
        dependencies=tuple(spec.dependencies),
        skill_schema_version=spec.schema_version,
        runtime_roots=spec.runtime_roots,
        requirements=tuple(spec.requirements) if spec.requirements else None,
        activation=activation,
        requirers=tuple(requirers) if requirers else None,
        substituted=substituted,
    )


def installed_context_sha256(installed_dir: Path, caches: frozenset[str] = frozenset()) -> str:
    """Hash an installed context as its marker does, leaving out the given cache files."""
    if not caches:
        return hashing.content_sha256(installed_dir)
    return hashing.content_sha256(installed_dir, exclude={".csk-install.json", *caches})


def _installed_context_files(installed_dir: Path) -> tuple[str, ...]:
    files: list[str] = []
    for path in installed_dir.rglob("*"):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"installed content contains a link: {path}")
        if stat.S_ISDIR(info.st_mode):
            # rglob silently skips a directory it cannot list; such a tree is
            # never reported as matching its marker.
            try:
                with os.scandir(path):
                    pass
            except OSError as exc:
                raise ValueError(f"installed content cannot be listed: {path}: {exc}") from exc
            continue
        if stat.S_ISREG(info.st_mode):
            relative = path.relative_to(installed_dir).as_posix()
            if relative != ".csk-install.json":
                files.append(relative)
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"installed content contains a special entry: {path}")
    return tuple(sorted(files))


def _marker_payload(
    plan: SkillPlan,
    effective_locale: str | None,
    agents: list[str],
    *,
    content_hash: str,
    files: list[str],
    activation: dict[str, object] | None,
    requirers: list[str] | None,
    substituted: str | None,
    mcp_servers: dict[str, list[str]] | None = None,
    attestation: dict[str, object] | None = None,
    builds: Mapping[str, install_marker.MarkerBuild] | None = None,
    build_source_identity: build_source.BuildSourceIdentity | None = None,
) -> dict[str, object]:
    marker_activation = _coerce_marker_activation(activation)
    marker_attestation = _coerce_marker_attestation(attestation)
    common: dict[str, Any] = dict(
        name=plan.decl.name,
        source=plan.decl.source,
        ref_kind=plan.resolved.kind,
        ref=plan.resolved.ref,
        commit=plan.resolved.commit,
        content_sha256=content_hash,
        locale=effective_locale,
        agents=tuple(agents),
        commands=tuple(
            command.name
            for command in plan.spec.commands.values()
            if command.type in {"script", "build"}
        ),
        dependencies=tuple(plan.spec.dependencies),
        skill_schema_version=plan.spec.schema_version,
        runtime_roots=plan.spec.runtime_roots,
        installed_at=(
            datetime.now(UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        files=tuple(files),
        git=plan.decl.git,
        requirements=(
            tuple(plan.spec.requirements)
            if plan.spec.requirements
            else None
        ),
        mcp_servers=(
            {
                name: tuple(found)
                for name, found in mcp_servers.items()
            }
            if mcp_servers is not None
            else None
        ),
        attestation=marker_attestation,
        activation=marker_activation,
        requirers=tuple(requirers) if requirers else None,
        substituted=substituted,
    )
    if plan.spec.schema_version >= 7:
        marker_builds = _normalize_marker_builds_v3(builds)
        # Marker v3 records a schema-7 installation and marker v4 a schema-8
        # one. The two shapes are identical; only the manifest band differs.
        marker: install_marker.InstallMarker
        if plan.spec.schema_version == 7:
            marker = install_marker.InstallMarkerV3(
                **common,
                build_roots=plan.spec.build_roots,
                builds=marker_builds,
                build_source=build_source_identity,
            )
        else:
            marker = install_marker.InstallMarkerV4(
                **common,
                build_roots=plan.spec.build_roots,
                builds=marker_builds,
                build_source=build_source_identity,
            )
    else:
        local_builds = _normalize_marker_builds_v2(builds)
        marker = install_marker.InstallMarkerV2(
            **common,
            build_roots=plan.spec.build_roots,
            builds=local_builds,
            build_source=build_source_identity,
        )
    return marker.to_json()


def _marker_is_current(
    marker: dict[str, object] | None,
    target: Path,
    plan: SkillPlan,
    locale_value: str | None,
    agents: list[str],
    *,
    activation: dict[str, object] | None = None,
    requirers: list[str] | None = None,
    substituted: str | None = None,
    mcp_servers: dict[str, list[str]] | None = None,
    attestation: dict[str, object] | None = None,
    builds: Mapping[str, install_marker.MarkerBuild] | None = None,
    build_source_identity: build_source.BuildSourceIdentity | None = None,
) -> bool:
    if not marker or not target.exists():
        return False
    schema_version = marker.get("schema_version")
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version
        not in install_marker.SUPPORTED_INSTALL_MARKER_SCHEMA_VERSIONS
    ):
        raise InstallError(
            f"Unsupported installed marker schema in "
            f"{terminal_text(target / '.csk-install.json')}"
        )
    try:
        typed_marker = install_marker.parse_install_marker(marker)
    except install_marker.InstallMarkerError:
        return False
    if not isinstance(
        typed_marker,
        (
            install_marker.InstallMarkerV1,
            install_marker.InstallMarkerV2,
            install_marker.InstallMarkerV3,
            install_marker.InstallMarkerV4,
        ),
    ):
        return False
    try:
        expected_activation = _coerce_marker_activation(activation)
        expected_attestation = _coerce_marker_attestation(attestation)
        expected_builds = _expected_marker_builds_json(
            plan.spec.schema_version,
            builds,
        )
    except (InstallError, install_marker.InstallMarkerError):
        return False
    expected_closure = _expected_legacy_marker_closure(
        name=plan.decl.name,
        decl=plan.decl,
        resolved=plan.resolved,
        spec=plan.spec,
        locale_value=locale_value,
        agents=agents,
        activation=expected_activation,
        requirers=requirers,
        substituted=substituted,
    )
    if not install_marker.legacy_marker_matches_closure(
        typed_marker,
        expected_closure,
    ):
        return False
    expected_mcp: dict[str, tuple[str, ...]] | None = (
        {
            name: tuple(sorted(set(found)))
            for name, found in sorted(mcp_servers.items())
        }
        if mcp_servers is not None
        else None
    )
    actual_mcp = (
        dict(typed_marker.mcp_servers)
        if typed_marker.mcp_servers is not None
        else None
    )
    if actual_mcp != expected_mcp:
        return False
    if typed_marker.attestation != expected_attestation:
        return False
    if isinstance(typed_marker, install_marker.InstallMarkerV1):
        if (
            plan.spec.build_roots
            or expected_builds
            or build_source_identity is not None
        ):
            return False
    else:
        if typed_marker.build_roots != tuple(sorted(set(plan.spec.build_roots))):
            return False
        if {
            name: build.to_json()
            for name, build in typed_marker.builds.items()
        } != expected_builds:
            return False
        if typed_marker.build_source != build_source_identity:
            return False
    if _installed_context_exposes_build_roots(marker, target, plan.spec.build_roots):
        return False
    actual_hash = hashing.content_sha256(target)
    if typed_marker.content_sha256 != actual_hash:
        return False
    try:
        actual_files = _installed_context_files(target)
    except (OSError, ValueError):
        return False
    return typed_marker.files == actual_files


def _installed_context_exposes_build_roots(
    marker: dict[str, object],
    target: Path,
    build_roots: tuple[str, ...],
) -> bool:
    if not build_roots:
        return False

    marker_files = marker.get("files")
    if not isinstance(marker_files, list):
        return True
    for relative in marker_files:
        if not isinstance(relative, str):
            return True
        if whitelist.is_below_excluded_root(Path(relative), build_roots):
            return True

    for build_root in build_roots:
        installed_root = target.joinpath(*build_root.split("/"))
        try:
            installed_root.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def _read_marker(path: Path) -> dict[str, object] | None:
    if not path.exists():
        return None
    try:
        data = protocol_json.loads(protocol_json.read_bytes(path))
    except (OSError, protocol_json.ProtocolJSONError):
        return None
    return data if isinstance(data, dict) else None


def _replace_dir(new_dir: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    backup = target.parent / f".{target.name}.backup-{os.getpid()}"
    if backup.exists():
        shutil.rmtree(backup)
    if target.exists() or target.is_symlink():
        target.rename(backup)
    try:
        new_dir.rename(target)
    except Exception:
        if backup.exists() and not target.exists():
            backup.rename(target)
        raise
    if backup.exists():
        shutil.rmtree(backup)


def _cleanup_removed_skills(project_root: Path, expected: set[str]) -> None:
    if not shims.require_real_managed_dir(
        project_root / ".agents",
        label="Managed directory",
        allow_missing=True,
    ):
        return
    _cleanup_removed_skills_root(project_root / ".agents" / "skills", expected)


def _cleanup_removed_skills_root(skills_root: Path, expected: set[str]) -> None:
    if not shims.require_real_managed_dir(
        skills_root,
        label="Managed directory",
        allow_missing=True,
    ):
        return
    for child in skills_root.iterdir():
        try:
            child_info = child.lstat()
        except FileNotFoundError:
            continue
        is_link = stat.S_ISLNK(child_info.st_mode)
        if not stat.S_ISDIR(child_info.st_mode) and not is_link:
            continue
        if child.name.startswith("."):
            continue
        if child.name not in expected:
            if is_link:
                child.unlink()
            else:
                shutil.rmtree(child)
