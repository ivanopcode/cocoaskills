"""Unified CLI exit codes, error classification, and non-interactive detection.

Exit code contract across CLI exceptions and refusals:
  0: success
  1: I/O, network, external tool failure, or v1 inspection findings
     (``csk skill check``, ``csk audit`` BLOCK/REQUIRE_PIN, ``csk status --check``
     preserve exit code 1 for backwards compatibility with v1 scripts)
  2: CLI argument / usage / syntax error (zero side effects)
  3: policy, audit, signature, schema, manifest, or security refusal
  4: lock or active lease contention
  5: state drift requiring explicit ``update``, ``recover``, or ``repair``
"""
from __future__ import annotations

from collections.abc import Mapping
import os
import re
import sys
from typing import Any

from .terminal import terminal_document, terminal_text

EXIT_OK = 0
EXIT_IO = 1
EXIT_PARTIAL_FAIL = 1
EXIT_USAGE = 2
EXIT_CONFIG = 2
EXIT_POLICY = 3
EXIT_LOCK = 4
EXIT_DRIFT = 5

HEADLESS_ENV_VARS: tuple[str, ...] = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "JENKINS_URL",
    "CSK_HEADLESS",
)

_CODE_TOKEN_RE = re.compile(r"^([a-z][a-z0-9_.-]*)(?:$|[:\s])")

_LOCK_CODES = frozenset(
    {
        "lock_conflict",
        "environment_home_leased",
        "profile_in_use",
        "profile_purge_in_progress",
    }
)

_DRIFT_CODES = frozenset(
    {
        "state_drift",
        "environment_home_stale",
        "environment_repair_needs_lock_migration",
        "environment_generation_changed",
        "composition_lock_mismatch",
        "transaction_recovery_required",
        "transaction_project_missing",
        "profile_update_confirmation_required",
        "posture_binding_stale",
        "source_lock_stale",
        "source_snapshot_changed",
    }
)

_IO_CODES = frozenset(
    {
        "io_error",
        "transport_error",
        "adapter_runtime_missing",
        "environment_executable_missing",
        "profile_skill_runtime_unavailable",
        "profile_source_path_missing",
        "profile_source_path_unreadable",
        "source_member_missing",
        "environment_repair_failed",
        "go_toolchain_missing",
        "toolchain_download_timeout",
        "source_endpoint_unavailable",
        "source_snapshot_unavailable",
    }
)

_USAGE_CODES = frozenset(
    {
        "usage",
        "invalid_argument",
        "non_interactive_required",
        "profile_name_invalid",
        "profile_use_invalid",
        "profile_update_invalid",
        "profile_install_ref_conflict",
        "profile_exec_arguments_invalid",
        "profile_operation_unknown",
        "profile_source_invalid",
        "profile_unknown",
        "profile_command_not_found",
        "profile_generation_unknown",
        "generation_pair_unknown",
        "environment_unsupported",
        "environment_platform_unsupported",
        "environment_login_interactive_required",
        "environment_in_place_unsupported",
        "environment_shared_unsupported",
        "environment_isolated_unsupported",
        "environment_credential_store_unsupported",
        "environment_credential_unsupported",
        "environment_mcp_unsupported",
        "environment_root_context_unsupported",
        "environment_materialize_adapter_unsupported",
        "environment_materialize_destination_invalid",
        "environment_materialize_relocation_unsupported",
        "environment_value_not_representable",
        "environment_schema_unknown",
        "environment_env_invalid",
        "environment_env_duplicate",
        "environment_env_forbidden",
        "environment_cwd_invalid",
        "environment_knob_invalid",
        "codex_settings_unsupported",
        "permission_policy_unsupported",
        "workspace_trust_path_invalid",
        "workspace_trust_path_missing",
        "workspace_trust_path_kind",
        "workspace_trust_environment_unsupported",
        "workspace_trust_binding_invalid",
        "credential_node_custody_stub",
        "workspace_trust_policy_enrollment_stub",
        "station_named_pipe_unsupported",
        "profile_provider_keyring_stub",
        "project_alias_reserved",
        "project_alias_invalid",
        "project_unknown",
        "config_key_unknown",
        "config_key_not_found",
        "config_value_invalid",
        "schema_unknown",
    }
)


def is_headless_env(env: Mapping[str, str] | None = None) -> bool:
    """Return whether a standard CI or headless environment variable is non-empty."""
    values = os.environ if env is None else env
    return any(bool(values.get(name, "").strip()) for name in HEADLESS_ENV_VARS)


def is_non_interactive(
    args: object | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
) -> bool:
    """Return whether interactive prompts must be refused immediately."""
    if args is not None and (
        bool(getattr(args, "non_interactive", False))
        or bool(getattr(args, "no_interactive", False))
    ):
        return True
    if is_headless_env(env):
        return True
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    return not (in_stream.isatty() and out_stream.isatty())


def extract_error_code(exc: BaseException) -> str | None:
    """Extract a stable machine error code from an exception when present."""
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code and _CODE_TOKEN_RE.match(code):
        return code
    text = str(exc).strip()
    if not text:
        return None
    match = _CODE_TOKEN_RE.match(text)
    if match:
        token = match.group(1)
        if "_" in token or "." in token or token == "usage":
            return token
    return None


def classify_code(code: str | None) -> int | None:
    """Map a machine error code to its unified exit code, or None if unclassified."""
    if not code:
        return None
    if code in _LOCK_CODES or code.startswith("environment_lease_"):
        return EXIT_LOCK
    if code in _DRIFT_CODES:
        return EXIT_DRIFT
    if code in _IO_CODES:
        return EXIT_IO
    if code in _USAGE_CODES:
        return EXIT_USAGE
    return EXIT_POLICY


def classify_exception(exc: BaseException) -> tuple[int, str]:
    """Return ``(exit_code, default_machine_code)`` for a CLI exception."""
    from . import config, git_ops, gitignore_gate, global_install, hybrid, installer, manifest, project_resolver
    from .agent_profiles_store import ProfileError
    from .audit import runner as audit_runner
    from .audit.backends import AuditBackendError
    from .locking import LockError
    from .sources import transport as source_transport
    from .transactions import TransactionError

    if isinstance(exc, LockError):
        return EXIT_LOCK, "lock_conflict"

    code = extract_error_code(exc)

    if isinstance(exc, TransactionError):
        text = str(exc)
        if "cannot read journal" in text:
            return EXIT_IO, code or "io_error"
        if code == "source_output_overlap" or "source_output_overlap" in text:
            return EXIT_POLICY, code or "source_output_overlap"
        if code in _DRIFT_CODES or "transaction_recovery_required" in text:
            return EXIT_DRIFT, code or "transaction_recovery_required"
        if "transaction_project_missing" in text:
            return EXIT_DRIFT, code or "transaction_project_missing"
        return EXIT_DRIFT, code or "transaction_recovery_required"

    if isinstance(exc, ProfileError):
        return classify_code(exc.code) or EXIT_POLICY, exc.code

    if isinstance(exc, (source_transport.TransportError, git_ops.GitError, AuditBackendError)):
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        return EXIT_IO, code or "transport_error"

    if isinstance(exc, OSError):
        return EXIT_IO, code or "io_error"

    if isinstance(exc, config.ConfigError):
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        return EXIT_POLICY, code or "config_invalid"

    if isinstance(exc, manifest.ManifestError):
        return EXIT_POLICY, code or "manifest_invalid"

    if isinstance(exc, gitignore_gate.GitignoreError):
        return EXIT_POLICY, code or "gitignore_policy_refused"

    if isinstance(exc, audit_runner.AuditError):
        text = str(exc)
        if text.startswith("Unknown project alias:"):
            return EXIT_USAGE, "project_unknown"
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        return EXIT_POLICY, code or "audit_refused"

    if isinstance(exc, hybrid.HybridError):
        return EXIT_POLICY, code or "hybrid_invalid"

    if isinstance(exc, (installer.InstallError, global_install.GlobalInstallError)):
        text = str(exc)
        if text.startswith("Unknown project alias:"):
            return EXIT_USAGE, "project_unknown"
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        if "transaction_recovery_required" in text or "transaction_project_missing" in text:
            return EXIT_DRIFT, "transaction_recovery_required"
        return EXIT_POLICY, code or "install_refused"

    if isinstance(exc, project_resolver.ProjectResolutionError):
        if str(exc).startswith("Unknown project alias:"):
            return EXIT_USAGE, "project_unknown"
        return EXIT_POLICY, code or "project_resolution_failed"

    if isinstance(exc, ValueError):
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        return EXIT_USAGE, "invalid_argument"

    return EXIT_IO, code or "io_error"


def format_error_line(
    exc: BaseException,
    default_code: str,
    *,
    message: str | None = None,
    preserve_newlines: bool = False,
) -> str:
    """Format one CLI error with a stable machine code as the first token."""
    raw_src = exc if message is None else message
    raw = terminal_document(str(raw_src)) if preserve_newlines else terminal_text(raw_src)
    if raw:
        match = _CODE_TOKEN_RE.match(raw)
        if match:
            token = match.group(1)
            if "_" in token or "." in token or token == "usage":
                return raw
    code = extract_error_code(exc) or default_code
    if not raw or raw == code:
        return code
    return f"{code}: {raw}"
