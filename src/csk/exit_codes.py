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

_NON_HEADLESS_VALUES = frozenset({"", "0", "false", "no", "off"})

_CODE_TOKEN_RE = re.compile(r"^([a-z][a-z0-9_.-]*)(?:$|[:\s])")
_DOTTED_CODE_PREFIXES = ("audit.", "static.", "skill.", "locale.")
_SNAKE_CODE_PREFIXES = (
    "adapter_",
    "audit_",
    "build_",
    "cache_",
    "catalog_",
    "claude_env_",
    "codex_",
    "composition_",
    "config_",
    "containment_",
    "context_",
    "credential_",
    "custody_",
    "defaults_",
    "dependency_",
    "destructive_bypass_",
    "dispatch_",
    "env_",
    "environment_",
    "gateway_",
    "generation_",
    "git_",
    "gitignore_",
    "go_",
    "guardrail_",
    "gui_",
    "hook_",
    "host_",
    "hybrid_",
    "install_",
    "invalid_",
    "io_",
    "launch_defaults_",
    "launch_digest_",
    "launch_path_",
    "lease_",
    "local_model_",
    "lock_",
    "manifest_",
    "mcp_",
    "missing_required_",
    "model_",
    "model_digest_",
    "model_fetcher_",
    "moved_tag",
    "native_args_",
    "network_",
    "non_interactive_",
    "passable_env_",
    "permission_",
    "permissions_",
    "policy_",
    "posture_",
    "profile_",
    "project_",
    "repo_provider_",
    "repository_",
    "sandbox_",
    "schema_",
    "security_",
    "shell_hook_",
    "sidecar_",
    "skillfile_",
    "slot_",
    "source_",
    "startup_verification_",
    "state_",
    "station_",
    "subcommand_",
    "system_",
    "tool_",
    "toolchain_",
    "transaction_",
    "transport_",
    "untrusted_",
    "workspace_trust_",
)
_POLICY_CODE_PREFIXES = (
    "audit.",
    "audit_",
    "static.",
    "skill.",
    "locale.",
    "build_",
    "cache_",
    "catalog_",
    "claude_env_",
    "codex_",
    "composition_",
    "config_backup_",
    "config_invalid",
    "config_path_",
    "containment_",
    "context_",
    "credential_",
    "custody_",
    "defaults_",
    "dependency_",
    "destructive_bypass_",
    "dispatch_",
    "env_reserved_",
    "environment_",
    "gateway_",
    "generation_",
    "git_",
    "gitignore_",
    "guardrail_",
    "gui_",
    "hook_",
    "host_",
    "hybrid_",
    "install_",
    "launch_defaults_",
    "launch_digest_",
    "launch_path_",
    "lease_",
    "local_model_",
    "manifest_",
    "mcp_",
    "model_",
    "model_digest_",
    "model_fetcher_",
    "moved_tag",
    "native_args_",
    "network_",
    "passable_env_",
    "permission_",
    "permissions_",
    "policy_",
    "posture_",
    "profile_",
    "project_context_",
    "repo_provider_",
    "repository_",
    "sandbox_",
    "security_",
    "shell_hook_",
    "sidecar_",
    "skillfile_",
    "slot_",
    "source_",
    "startup_verification_",
    "station_",
    "subcommand_",
    "system_",
    "tool_",
    "untrusted_",
    "workspace_trust_",
)

_LOCK_CODES = frozenset(
    {
        "lock_conflict",
        "lease_conflict",
        "environment_home_leased",
        "profile_in_use",
        "profile_purge_in_progress",
        "gateway_lock_timeout",
        "gateway_lock_conflict",
        "gateway_chain_broken",
        "gateway_pool_holders_active",
        "local_model_holders_active",
        "local_model_in_use",
        "local_model_lock_conflict",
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
        "catalog_drift_detected",
        "gateway_template_drift",
        "gateway_epoch_changed",
        "gateway_chain_binding_mismatch",
        "launch_digest_mismatch",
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
        "tool_download_unavailable",
        "tool_provisioning_pypi_failed",
        "tool_offline_artifact_missing",
        "launch_path_unavailable",
        "repository_endpoint_unavailable",
        "source_endpoint_unavailable",
        "source_snapshot_unavailable",
        "network_route_unavailable",
        "gateway_unreachable",
        "gateway_upstream_unreachable",
        "gateway_upstream_unavailable",
        "gateway_login_required",
        "gateway_health_probe_failed",
        "gateway_keychain_unavailable",
        "gateway_keychain_locked",
        "gateway_ledger_io_error",
        "catalog_source_unavailable",
        "model_fetcher_io_error",
        "model_fetcher_network_error",
        "model_fetcher_unavailable",
        "local_model_engine_missing",
        "local_model_engine_unavailable",
        "local_model_unavailable",
        "sidecar_control_io_error",
        "sidecar_exited_unexpectedly",
        "sidecar_token_provider_unavailable",
    }
)

_USAGE_CODES = frozenset(
    {
        "usage",
        "invalid_argument",
        "non_interactive_required",
        "missing_required_selector",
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
        "environment_login_unsupported",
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
        "project_binding_invalid",
        "project_unknown",
        "gateway_unknown",
        "gateway_alias_invalid",
        "gateway_ledger_invalid_query",
        "slot_tag_invalid",
        "slot_ref_invalid",
        "catalog_unknown",
        "catalog_entry_unknown",
        "local_model_unknown",
        "config_key_unknown",
        "config_key_not_found",
        "config_value_invalid",
        "schema_unknown",
        "mcp_local_target_invalid",
        "transaction_unknown",
    }
)


def _is_machine_code_token(token: str) -> bool:
    if token == "usage":
        return True
    if "." in token:
        return token.startswith(_DOTTED_CODE_PREFIXES)
    if "_" in token:
        if token.startswith(_SNAKE_CODE_PREFIXES):
            return True
        # Wire-schema validation codes emitted as `<schema-name>_invalid` (e.g. `manager-config-v2_invalid`).
        if "-" in token and token.endswith("_invalid"):
            return True
    return False


def is_headless_env(env: Mapping[str, str] | None = None) -> bool:
    """Return whether a standard CI or headless environment variable is truthy."""
    values = os.environ if env is None else env
    return any(
        values.get(name, "").strip().lower() not in _NON_HEADLESS_VALUES
        for name in HEADLESS_ENV_VARS
    )


def is_non_interactive(
    args: object | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    require_stderr_tty: bool = False,
) -> bool:
    """Return whether interactive prompts must be refused immediately.

    Requires ``stdin`` and ``stdout`` to be TTYs by default; when
    ``require_stderr_tty=True`` (or an explicit ``stderr`` stream is passed),
    ``stderr`` must also be a TTY.
    """
    if args is not None and (
        bool(getattr(args, "non_interactive", False))
        or bool(getattr(args, "no_interactive", False))
    ):
        return True
    if is_headless_env(env):
        return True
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    if in_stream is None or out_stream is None:
        return True
    in_tty = getattr(in_stream, "isatty", None)
    out_tty = getattr(out_stream, "isatty", None)
    if not (callable(in_tty) and bool(in_tty()) and callable(out_tty) and bool(out_tty())):
        return True
    if require_stderr_tty or stderr is not None:
        err_stream = sys.stderr if stderr is None else stderr
        if err_stream is None:
            return True
        err_tty = getattr(err_stream, "isatty", None)
        if not (callable(err_tty) and bool(err_tty())):
            return True
    return False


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
        if _is_machine_code_token(token):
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
    if code in _IO_CODES or code.startswith("build_repository_transport_"):
        return EXIT_IO
    if code in _USAGE_CODES:
        return EXIT_USAGE
    if code.startswith(_POLICY_CODE_PREFIXES):
        return EXIT_POLICY
    return None


def classify_exception(exc: BaseException) -> tuple[int, str]:
    """Return ``(exit_code, default_machine_code)`` for a CLI exception."""
    from . import config, git_ops, gitignore_gate, global_install, hybrid, installer, manifest, project_resolver
    from .agent_profiles_store import ProfileError
    from .audit import runner as audit_runner
    from .audit.backends import AuditBackendError
    from .gateway_connect import ConnectRelayError
    from .gateway_proxy import GatewayProxyError
    from .gateway_sidecar import GatewaySidecarError
    from .locking import LockError
    from .sandbox_runtime import SandboxRuntimeError
    from .sources import transport as source_transport
    from .transactions import TransactionError

    if isinstance(exc, LockError):
        return EXIT_LOCK, "lock_conflict"

    code = extract_error_code(exc)

    if isinstance(exc, SandboxRuntimeError):
        typed_sb_code = exc.code if isinstance(exc.code, str) and exc.code else code
        if typed_sb_code is not None:
            mapped = classify_code(typed_sb_code)
            if mapped is not None:
                return mapped, typed_sb_code
        return EXIT_POLICY, typed_sb_code or "containment_unavailable"

    if isinstance(exc, GatewaySidecarError):
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        return EXIT_IO, code or "sidecar_error"

    if isinstance(exc, (ConnectRelayError, GatewayProxyError)):
        if code is not None:
            mapped = classify_code(code)
            if mapped is not None:
                return mapped, code
        fallback = EXIT_IO if getattr(exc, "status", 500) >= 500 else EXIT_POLICY
        default_name = "gateway_connect_error" if isinstance(exc, ConnectRelayError) else "gateway_proxy_error"
        return fallback, code or default_name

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
        mapped = classify_code(exc.code)
        return (mapped if mapped is not None else EXIT_POLICY), exc.code

    if isinstance(exc, git_ops.GitError):
        typed_code = exc.code if isinstance(exc.code, str) and exc.code else None
        if typed_code is not None:
            mapped = classify_code(typed_code)
            if mapped is not None:
                return mapped, typed_code
        return EXIT_IO, typed_code or "transport_error"

    if isinstance(exc, (source_transport.TransportError, AuditBackendError)):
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
            if _is_machine_code_token(token):
                return raw
    code = extract_error_code(exc) or default_code
    if not raw or raw == code:
        return code
    return f"{code}: {raw}"
