from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import struct
import sys
import tempfile
import threading
import time
import unicodedata
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO, Callable, Mapping, Sequence

from . import git_trust, protocol_json
from .terminal import shell_word
if sys.platform == "win32":
    from . import _windows_git_process as subprocess
else:
    import subprocess
from .build_repository import (
    LockedCommit,
    RepositorySource,
    is_valid_ref_name,
    parse_locked_commit,
    parse_repository_source,
)
from .config import GlobalConfig


IDENTITY_INVALID = "build_repository_identity_invalid"
SOURCE_UNAVAILABLE = "build_repository_source_unavailable"
REF_MOVED = "build_repository_ref_moved"
INCOMPLETE_SOURCE = "build_repository_incomplete_source"
LOCKED_TAG_OBJECT = "build_repository_locked_tag_object"
OBJECT_SEMANTICS_INVALID = "build_repository_git_object_semantics_invalid"
LFS_UNSUPPORTED = "build_repository_git_lfs_unsupported"
LOCAL_GITFILE_UNSUPPORTED = "build_repository_local_gitfile_unsupported"
LOCAL_BARE_UNSUPPORTED = "build_repository_local_bare_unsupported"
LOCAL_LINKED_UNSUPPORTED = "build_repository_local_linked_worktree_unsupported"
LOCAL_LAYOUT_UNSAFE = "build_repository_local_layout_unsafe"
LOCAL_FORMAT_UNSUPPORTED = "build_repository_local_format_unsupported"
LOCAL_OBJECT_FORMAT_UNSUPPORTED = "build_repository_local_object_format_unsupported"
LOCAL_CLEANUP_FAILED = "build_repository_local_cleanup_failed"
SSH_CREDENTIAL_UNUSABLE = "build_repository_ssh_credential_unusable"
SSH_CREDENTIAL_MISSING = "build_repository_ssh_credential_missing"
CREDENTIAL_POLICY_INVALID = "build_repository_credential_policy_invalid"
HTTPS_BROKER_TOKEN_ENV = "CSK_HTTPS_BROKER_TOKEN"

OPERATOR_SSH_IDENTITY_ENV = "CSK_BUILD_SSH_IDENTITY"
OPERATOR_SSH_AGENT_ENV = "CSK_BUILD_SSH_AGENT"
OPERATOR_SSH_KNOWN_HOSTS_ENV = "CSK_BUILD_SSH_KNOWN_HOSTS"
OPERATOR_SSH_AGENT_AUTO = "auto"
_WINDOWS_SSH_AGENT_PIPE = r"\\.\pipe\openssh-ssh-agent"

_HEX_BY_FORMAT = {
    "sha1": re.compile(r"^[0-9a-f]{40}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}
_CONFIG_TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")
_MAX_KNOWN_HOSTS_BYTES = 1 << 20


class GitAdmissionError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        failure_class: str | None = None,
        hints: tuple[str, ...] = (),
        repository: str | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.failure_class = failure_class
        self.hints = hints
        self.repository = repository


_CLEANUP_ATTEMPTS = 5
_CLEANUP_BACKOFF_SECONDS = 0.1


def _unseal_tree(root: Path) -> None:
    # Symlinks are skipped rather than chmodded: os.chmod follows them, and
    # rmtree unlinks them without following, so the target is never ours to
    # touch.  Failures are ignored here because rmtree reports them precisely.
    for directory, directories, files in os.walk(root, topdown=True):
        parent = Path(directory)
        for name in (*directories, *files):
            child = parent / name
            try:
                if not child.is_symlink():
                    os.chmod(child, stat.S_IRWXU)
            except OSError:
                pass
    try:
        os.chmod(root, stat.S_IRWXU)
    except OSError:
        pass


def _remove_private_root(root: Path) -> OSError | None:
    """Remove the private admission root and report, never raise, a failure.

    ``_seal_object_store`` leaves 0o400 files under 0o500 directories, which
    ``TemporaryDirectory`` used to absorb — its ``_rmtree`` resets permissions
    on refusal.  A plain ``shutil.rmtree`` does not, so the tree is unsealed
    first, on every attempt.  On POSIX that is required and demonstrated: the
    seal alone stops the unlink.  On Windows the same ``chmod`` sets
    FILE_ATTRIBUTE_READONLY, which ``rmtree`` also refuses — that follows by
    construction and has *not* been reproduced natively; do not cite it as an
    observation.

    It is also not what produced the reported ``[WinError 5]``.  On the
    operator host the refusal came from a still-live ``git cat-file --batch``
    holding the copied ``pack-*.idx`` mapped: ``_ObjectReader.read`` short-read
    its stdout pipe, so the child never exited (BUG-260806-1bwq2z).  Windows
    has no unlink-while-open, so the delete failed and the bare
    ``PermissionError`` masked the real admission diagnostic.

    The retry is therefore defensive, not the remedy.  It covers a refusal by a
    handle that is closing but not yet closed, whichever one holds it; it
    cannot outlast a handle that is still owned, and it is not a substitute for
    closing the reader.
    """
    last: OSError | None = None
    for attempt in range(_CLEANUP_ATTEMPTS):
        _unseal_tree(root)
        try:
            shutil.rmtree(root)
        except FileNotFoundError:
            return None
        except OSError as exc:
            last = exc
        else:
            return None
        if attempt + 1 < _CLEANUP_ATTEMPTS:
            time.sleep(_CLEANUP_BACKOFF_SECONDS * (attempt + 1))
    return last


@dataclass(frozen=True)
class Limits:
    timeout_seconds: float = 120.0
    max_objects: int = 200_000
    max_object_bytes: int = 512 << 20
    max_expanded_bytes: int = 2 << 30
    max_files: int = 200_000
    max_path_bytes: int = 4096
    max_tree_depth: int = 128
    max_tag_depth: int = 16
    # A transport plan supplies one absolute deadline for all endpoint
    # attempts.  ``None`` keeps the legacy direct-lane API compatible; the
    # first admission call turns it into an absolute monotonic deadline.
    deadline: float | None = None


@dataclass(frozen=True)
class OperatorSSHCredentials:
    """Operator-selected SSH material for external build repository fetches.

    The operator names this material explicitly (``csk install`` flags or the
    ``CSK_BUILD_SSH_*`` variables).  Skill manifests and package data never
    reach these fields, and nothing here is inherited from the ambient
    environment except through a capture the operator asked for.
    """

    identity: Path | None = None
    agent_socket: Path | None = None
    known_hosts: Path | None = None

    @property
    def selected(self) -> bool:
        return self.identity is not None or self.agent_socket is not None


@dataclass(frozen=True)
class OperatorHTTPSCredentials:
    """Operator-selected HTTPS token routing for one build repository fetch.

    The manager resolves the operator's selection into a concrete secret
    before the fetch begins — reading a credential helper is manager work,
    not broker work — and hands the broker only what one pinned host needs.
    ``token_value`` is excluded from ``repr`` so it can never reach a
    diagnostic (spec 11.1: broker values must not enter a receipt, marker, or
    diagnostic); ``source`` is kept for provenance in messages.
    """

    scope: str
    host: str
    source: str  # "git-credentials" | "keyring" | "env" — provenance only
    username: str
    token_value: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class GitTool:
    executable: Path
    exec_path: Path
    allowed_versions: tuple[str, ...]
    askpass: Path | None = None
    ssh: Path | None = None
    ssh_credentials: OperatorSSHCredentials | None = None
    https_credentials: OperatorHTTPSCredentials | None = None
    https_trust_args: tuple[str, ...] | None = None


def https_trust_args(
    tool: GitTool | None = None, *, config: GlobalConfig | None = None
) -> tuple[str, ...]:
    try:
        if tool is not None and tool.https_trust_args is not None:
            return check_https_trust_args(tool.https_trust_args)
        return git_trust.https_git_args(config)
    except git_trust.GitTrustError as exc:
        raise GitAdmissionError(exc.code, exc.detail, failure_class="integrity") from exc


def check_https_trust_args(arguments: tuple[str, ...]) -> tuple[str, ...]:
    try:
        return git_trust.check_git_args(arguments)
    except git_trust.GitTrustError as exc:
        raise GitAdmissionError(exc.code, exc.detail, failure_class="integrity") from exc


@dataclass(frozen=True)
class SSHPolicy:
    wrapper: Path
    ssh: Path
    expected_host: str
    repository_path: str
    empty_config: Path
    known_hosts: Path
    empty_known_hosts: Path
    identity: Path | None = None
    agent_socket: Path | None = None
    connect_timeout: int = 15
    connect_port: int = 22
    # Git adds this port to the SSH command line when the source URL carried
    # an explicit SSH URI port.  It is distinct from the port passed to the
    # real ssh executable: the wrapper must pin both shapes.
    invocation_port: int | None = None


@dataclass(frozen=True)
class NetworkEndpoint:
    """The manager-approved connection target for one Git attempt.

    ``listed_url`` is the policy value and ``remote_url`` is the literal URL
    handed to Git after the policy resolver has selected the connection host.
    The latter is manager-owned data: it is never read from Git config or from
    the ambient environment. ``ssh_host`` and ``repository_path`` pin the
    arguments the SSH wrapper is allowed to receive.
    """

    listed_url: str
    remote_url: str
    identity: str
    transport: str
    host: str
    port: int
    ssh_host: str
    repository_path: str
    connect_port: int = 22
    # ``None`` means the listed URL uses scp/default SSH spelling.  An integer
    # preserves an explicit URI port, including explicit ``22``.
    git_port: int | None = None


@dataclass(frozen=True)
class SnapshotFile:
    path: str
    content: bytes
    executable: bool = False


@dataclass(frozen=True)
class Snapshot:
    object_format: str
    commit: str
    files: tuple[SnapshotFile, ...]
    canonical_bytes: bytes
    digest: str
    tag_verified: bool = False
    commit_object: bytes = field(default=b"", compare=False, repr=False)
    tag_object: bytes = field(default=b"", compare=False, repr=False)

    def materialize(self, destination: Path) -> None:
        if destination.exists():
            if (
                destination.is_symlink()
                or not destination.is_dir()
                or any(destination.iterdir())
            ):
                raise GitAdmissionError(
                    LOCAL_LAYOUT_UNSAFE,
                    "snapshot destination is not an empty directory",
                )
        else:
            destination.mkdir(mode=0o700, parents=True)
        root = destination.resolve(strict=True)
        for item in self.files:
            target = destination.joinpath(*item.path.split("/"))
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if (
                target.parent.resolve(strict=True) != root
                and root not in target.parent.resolve(strict=True).parents
            ):
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID, "snapshot path escapes destination"
                )
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(target, flags, 0o700 if item.executable else 0o600)
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(item.content)
                    stream.flush()
                os.fsync(fd)
            finally:
                os.close(fd)


@dataclass(frozen=True)
class _PrivatePaths:
    root: Path
    repository: Path
    work: Path
    home: Path
    config: Path
    template: Path
    hooks: Path
    empty_path: Path
    ssh: Path
    https: Path


@dataclass(frozen=True)
class _FileProof:
    path: Path
    device: int
    inode: int
    size: int
    mode: int
    mtime_ns: int
    digest: bytes


@dataclass(frozen=True)
class _RawObject:
    oid: str
    kind: str
    data: bytes


def error_code(error: BaseException | None) -> str:
    return error.code if isinstance(error, GitAdmissionError) else ""


def capture_operator_ssh_credentials(
    environment: Mapping[str, str] | None = None,
    *,
    identity: str | None = None,
    agent: str | None = None,
    known_hosts: str | None = None,
) -> OperatorSSHCredentials:
    """Capture the operator's SSH selection for external build repositories.

    Command-line values win over ``CSK_BUILD_SSH_*``.  ``agent`` accepts the
    literal ``auto`` to select the Windows OpenSSH service pipe or adopt the
    operator's live POSIX ``SSH_AUTH_SOCK``; every other
    value is an absolute socket path.  ``known_hosts`` defaults to the operator
    home's ``.ssh/known_hosts`` because the fetch pins
    ``StrictHostKeyChecking=yes`` and has no other source of truth for host keys.

    Callers must invoke this at process entry, before any project-owned state
    can influence the environment.
    """

    source = os.environ if environment is None else environment
    raw_identity = identity if identity is not None else source.get(
        OPERATOR_SSH_IDENTITY_ENV
    )
    raw_agent = agent if agent is not None else source.get(OPERATOR_SSH_AGENT_ENV)
    raw_known_hosts = known_hosts if known_hosts is not None else source.get(
        OPERATOR_SSH_KNOWN_HOSTS_ENV
    )
    if raw_agent == OPERATOR_SSH_AGENT_AUTO:
        raw_agent = (
            _WINDOWS_SSH_AGENT_PIPE
            if os.name == "nt"
            else source.get("SSH_AUTH_SOCK")
        )
        if not raw_agent:
            raise GitAdmissionError(
                SSH_CREDENTIAL_MISSING,
                "SSH agent was requested but SSH_AUTH_SOCK is not set",
            )
    resolved = OperatorSSHCredentials(
        identity=Path(raw_identity) if raw_identity else None,
        agent_socket=Path(raw_agent) if raw_agent else None,
        known_hosts=(
            Path(raw_known_hosts)
            if raw_known_hosts
            else _operator_known_hosts_default(source)
        ),
    )
    if not resolved.selected:
        return resolved
    return validate_operator_ssh_credentials(resolved)


def validate_operator_ssh_credentials(
    credentials: OperatorSSHCredentials,
) -> OperatorSSHCredentials:
    """Resolve every operator-named path and prove it is the admitted kind.

    Operator paths are resolved rather than rejected for being symbolic links:
    a live agent socket is conventionally a stable symlink onto a per-session
    rendezvous point.  What must hold is that the resolved target exists and is
    the right kind of object.
    """

    admitted: dict[str, Path | None] = {}
    for field, label, kind in (
        ("identity", "SSH identity", "file"),
        ("agent_socket", "SSH agent socket", "socket"),
        ("known_hosts", "SSH known hosts", "file"),
    ):
        path: Path | None = getattr(credentials, field)
        if path is None:
            admitted[field] = None
            continue
        _validate_ssh_literal_path(path)
        if kind == "socket" and os.name == "nt":
            if path != Path(_WINDOWS_SSH_AGENT_PIPE):
                raise GitAdmissionError(
                    IDENTITY_INVALID, "SSH agent socket is not the admitted Windows pipe"
                )
            if not _windows_ssh_agent_pipe_available():
                raise GitAdmissionError(IDENTITY_INVALID, "SSH agent pipe is unavailable")
            admitted[field] = path
            continue
        if not path.is_absolute():
            raise GitAdmissionError(IDENTITY_INVALID, f"{label} path must be absolute")
        try:
            target = path.resolve(strict=True)
            info = target.lstat()
        except OSError as exc:
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} is unavailable"
            ) from exc
        _validate_ssh_literal_path(target)
        valid = (
            stat.S_ISSOCK(info.st_mode)
            if kind == "socket"
            else stat.S_ISREG(info.st_mode)
        )
        if not valid:
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} is not an admitted {kind}"
            )
        admitted[field] = target
    return OperatorSSHCredentials(**admitted)


def _windows_ssh_agent_pipe_available() -> bool:
    # stat/resolve opens named pipes and can fail with ERROR_PIPE_BUSY. Probe
    # availability without opening a client connection or changing agent state.
    import ctypes
    from ctypes import wintypes

    # Non-Windows type stubs omit these Windows-only ctypes APIs.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    wait = kernel32.WaitNamedPipeW
    wait.argtypes = (wintypes.LPCWSTR, wintypes.DWORD)
    wait.restype = wintypes.BOOL
    return bool(wait(_WINDOWS_SSH_AGENT_PIPE, 1)) or ctypes.get_last_error() == 121  # type: ignore[attr-defined]


def _operator_known_hosts_default(environment: Mapping[str, str]) -> Path | None:
    for name in ("HOME", "USERPROFILE"):
        home = environment.get(name)
        if not home:
            continue
        candidate = Path(home) / ".ssh" / "known_hosts"
        if candidate.is_absolute() and candidate.is_file():
            return candidate
    return None


def ssh_endpoint(source: RepositorySource) -> tuple[str, str]:
    """Derive the exact ``(host, path)`` pair Git hands to the SSH program.

    Git passes ``user@host`` verbatim and quotes the path exactly as written:
    ``ssh://`` sources keep their leading slash, scp-like sources do not.
    """

    raw = source.git
    if raw.startswith("ssh://"):
        remainder = raw[len("ssh://") :]
        boundary = remainder.find("/")
        if boundary <= 0:
            raise GitAdmissionError(
                IDENTITY_INVALID, "SSH source has no repository path"
            )
        return remainder[:boundary], remainder[boundary:]
    host, colon, path = raw.partition(":")
    if not colon or not host or not path:
        raise GitAdmissionError(IDENTITY_INVALID, "SSH source has no repository path")
    return host, path


def _validate_ssh_literal_path(path: Path) -> None:
    if "%" in os.fspath(path) or "${" in os.fspath(path):
        raise GitAdmissionError(
            IDENTITY_INVALID,
            "SSH paths cannot contain '%' or '${': SSH would expand the pinned path",
        )


def _ssh_config_path(path: Path) -> str:
    value = os.fspath(path)
    _validate_ssh_literal_path(path)
    if sys.platform == "win32":
        value = value.replace("\\", "/")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def exact_ssh_command(policy: SSHPolicy, argv: Sequence[str]) -> tuple[str, ...]:
    expected_command = f"git-upload-pack '{policy.repository_path}'"
    expected_parts = [os.fspath(policy.wrapper)]
    if policy.invocation_port is not None:
        expected_parts.extend(("-p", str(policy.invocation_port)))
    expected_parts.extend((policy.expected_host, expected_command))
    expected = tuple(expected_parts)
    if tuple(argv) != expected:
        raise GitAdmissionError(
            IDENTITY_INVALID, "SSH wrapper invocation does not match protected policy"
        )
    required_paths = (
        policy.wrapper,
        policy.ssh,
        policy.empty_config,
        policy.known_hosts,
        policy.empty_known_hosts,
    )
    if (
        any(not path.is_absolute() for path in required_paths)
        or policy.connect_timeout <= 0
        or policy.connect_port <= 0
        or policy.connect_port > 65535
        or policy.invocation_port is not None
        and not 1 <= policy.invocation_port <= 65535
    ):
        raise GitAdmissionError(IDENTITY_INVALID, "SSH policy is invalid")
    command = [
        os.fspath(policy.ssh),
        "-F",
        os.fspath(policy.empty_config),
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "NumberOfPasswordPrompts=0",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "HostbasedAuthentication=no",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + _ssh_config_path(policy.known_hosts),
        "-o",
        "GlobalKnownHostsFile=" + _ssh_config_path(policy.empty_known_hosts),
        "-o",
        "CheckHostIP=no",
        "-o",
        "VerifyHostKeyDNS=no",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "RequestTTY=no",
        "-o",
        "EscapeChar=none",
        "-o",
        "EnableEscapeCommandline=no",
        "-o",
        "CanonicalizeHostname=no",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        f"ConnectTimeout={policy.connect_timeout}",
    ]
    identity = policy.identity
    agent_socket = policy.agent_socket
    if (identity is not None and not identity.is_absolute()) or (
        agent_socket is not None and not agent_socket.is_absolute()
    ):
        raise GitAdmissionError(
            IDENTITY_INVALID, "SSH authentication material must be absolute"
        )
    if identity is not None:
        _validate_ssh_literal_path(identity)
    if identity is not None and agent_socket is not None:
        # The agent holds the private key, and the identity pins which agent key
        # is offered.  Without the pin a populated agent walks every loaded key
        # and the server closes the connection on MaxAuthTries before reaching
        # the one that authenticates.
        command.extend(
            (
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=" + _ssh_config_path(agent_socket),
                "-i",
                os.fspath(identity),
            )
        )
    elif identity is not None:
        command.extend(
            (
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-i",
                os.fspath(identity),
            )
        )
    elif agent_socket is not None:
        command.extend(
            (
                "-o",
                "IdentitiesOnly=no",
                "-o",
                "IdentityFile=none",
                "-o",
                "IdentityAgent=" + _ssh_config_path(agent_socket),
            )
        )
    else:
        raise GitAdmissionError(
            IDENTITY_INVALID,
            "SSH authentication policy must select an identity, an agent, or both",
        )
    command.extend((policy.expected_host, expected_command))
    if policy.connect_port != 22:
        command[-2:-2] = ("-p", str(policy.connect_port))
    return tuple(command)


def _admission_deadline(limits: Limits) -> float:
    """Return the one monotonic deadline governing this admission."""

    return (
        limits.deadline
        if limits.deadline is not None
        else time.monotonic() + limits.timeout_seconds
    )


def _remaining_limits(limits: Limits, deadline: float) -> Limits:
    """Give one blocking stage only the time left in the outer admission."""

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "trusted Git admission deadline expired",
            failure_class="timeout",
        )
    return replace(limits, timeout_seconds=remaining, deadline=deadline)


def validate_git_tool(tool: GitTool, *, timeout_seconds: float = 10.0) -> None:
    if timeout_seconds <= 0:
        raise GitAdmissionError(IDENTITY_INVALID, "trusted Git version probe deadline expired")
    https_trust_args(tool)
    for label, path, directory in (
        ("git", tool.executable, False),
        ("git exec path", tool.exec_path, True),
    ):
        try:
            info = path.lstat()
        except OSError as exc:
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} is unavailable"
            ) from exc
        valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if not path.is_absolute() or stat.S_ISLNK(info.st_mode) or not valid:
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} path is not an admitted ordinary object"
            )
    for label, optional_path in (
        ("credential broker", tool.askpass),
        ("operator SSH program", tool.ssh),
    ):
        if optional_path is None:
            continue
        try:
            info = optional_path.lstat()
        except OSError as exc:
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} is unavailable"
            ) from exc
        if (
            not optional_path.is_absolute()
            or stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
        ):
            raise GitAdmissionError(
                IDENTITY_INVALID, f"{label} is not an admitted absolute regular file"
            )
    try:
        with git_trust.private_git_trust(https_trust_args(tool)) as trust:
            environment = trust.environment(_clean_discovery_environment())
            result = subprocess.run(
                git_trust.pinned_command((os.fspath(tool.executable), "--version"), environment),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=environment,
                timeout=timeout_seconds,
                check=True,
            )
    except git_trust.GitTrustError as exc:
        raise GitAdmissionError(exc.code, exc.detail, failure_class="integrity") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "trusted Git version probe timed out",
            failure_class="timeout",
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitAdmissionError(
            IDENTITY_INVALID, "trusted Git version probe failed"
        ) from exc
    if len(result.stdout) > 256:
        raise GitAdmissionError(IDENTITY_INVALID, "trusted Git version probe failed")
    try:
        version = result.stdout.decode("ascii", "strict").strip()
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(
            IDENTITY_INVALID, "trusted Git version probe returned invalid text"
        ) from exc
    if not any(
        prefix and version.startswith(prefix) for prefix in tool.allowed_versions
    ):
        raise GitAdmissionError(
            IDENTITY_INVALID, "Git release family is not operator-pinned"
        )


def _require_network_target(
    source: RepositorySource,
    connection: NetworkEndpoint | None,
) -> None:
    """Validate the connection target against the source for one operation.

    Shared by lock-based acquisition and ref resolution so the two cannot
    drift: without a connection the source must be canonical parsed input,
    and with one every connection field must agree with the source.
    """
    if connection is None:
        try:
            parsed_source = parse_repository_source(source.git)
        except ValueError as exc:
            raise GitAdmissionError(IDENTITY_INVALID, "network source is invalid") from exc
        if parsed_source != source:
            raise GitAdmissionError(
                IDENTITY_INVALID, "network source is not canonical parsed input"
            )
    elif (
        connection.listed_url != source.git
        or connection.identity != source.identity
        or connection.transport != source.transport
        or connection.transport not in {"https", "ssh"}
        or not connection.host
        or not connection.ssh_host
        or not connection.repository_path
        or connection.port <= 0
        or connection.port > 65535
        or connection.connect_port <= 0
        or connection.connect_port > 65535
        or connection.git_port is not None
        and not 1 <= connection.git_port <= 65535
        or connection.transport != "ssh"
        and connection.git_port is not None
        or not connection.remote_url
    ):
        raise GitAdmissionError(
            IDENTITY_INVALID, "network connection target is not canonical"
        )


def _require_transport_credentials(
    source: RepositorySource,
    tool: GitTool,
) -> None:
    """Validate the tool carries the credential surface the transport needs.

    Shared by lock-based acquisition and ref resolution: HTTPS needs the
    manager credential broker and SSH needs the operator program with
    selected identity material.
    """
    if source.transport == "https" and tool.askpass is None:
        raise GitAdmissionError(
            IDENTITY_INVALID, "HTTPS requires a manager credential broker"
        )
    if source.transport == "ssh" and tool.ssh is None:
        raise GitAdmissionError(
            IDENTITY_INVALID, "SSH requires the operator-provided ssh program"
        )
    if source.transport == "ssh" and not (
        tool.ssh_credentials is not None and tool.ssh_credentials.selected
    ):
        raise GitAdmissionError(
            SSH_CREDENTIAL_MISSING,
            "SSH build repositories require an operator identity or agent; "
            f"pass --build-ssh-identity/--build-ssh-agent or set "
            f"{OPERATOR_SSH_IDENTITY_ENV}/{OPERATOR_SSH_AGENT_ENV}",
        )


@contextmanager
def _annotate_repository_failure(identity: str) -> Iterator[None]:
    try:
        yield
    except GitAdmissionError as exc:
        if exc.repository is None:
            exc.repository = identity
        raise


def acquire_network(
    source: RepositorySource,
    lock: LockedCommit,
    tool: GitTool,
    *,
    tag: str | None = None,
    limits: Limits = Limits(),
    connection: NetworkEndpoint | None = None,
) -> Snapshot:
    trust_args = https_trust_args(tool)
    tool = replace(tool, https_trust_args=trust_args)
    deadline = _admission_deadline(limits)
    # The tool probe is part of the same admission budget as init, fetch and
    # raw-object proof.  A direct caller gets an absolute deadline here; a
    # transport plan passes the already-created deadline through unchanged.
    probe_limits = _remaining_limits(limits, deadline)
    validate_git_tool(
        tool, timeout_seconds=min(10.0, probe_limits.timeout_seconds)
    )
    limits = replace(limits, deadline=deadline)
    _require_network_target(source, connection)
    try:
        parse_locked_commit(
            {"object_format": lock.object_format, "hex": lock.hex}, field="lock"
        )
    except ValueError as exc:
        raise GitAdmissionError(IDENTITY_INVALID, "invalid immutable lock") from exc
    _require_transport_credentials(source, tool)
    if source.transport not in {"https", "ssh"} or (
        tag is not None and not is_valid_ref_name(tag)
    ):
        raise GitAdmissionError(
            IDENTITY_INVALID, "network source or exact tag is invalid"
        )
    _preflight_ssh(source, tool)
    with (
        _annotate_repository_failure(source.identity),
        tempfile.TemporaryDirectory(prefix="csk-buildrepo-") as raw_root,
    ):
        paths = _make_private_paths(Path(raw_root))
        _remaining_limits(limits, deadline)
        ssh_command = (
            _materialize_ssh_wrapper(paths, tool, source, connection)
            if source.transport == "ssh"
            else None
        )
        https_broker = (
            _materialize_https_broker(
                paths,
                source,
                tool.https_credentials,
                expected_host=connection.host if connection is not None else None,
            )
            if source.transport == "https" and tool.https_credentials is not None
            else None
        )
        environment = _clean_git_environment(
            paths,
            tool,
            source.transport,
            ssh_command=ssh_command,
            https_broker=https_broker,
            https_token=(
                tool.https_credentials.token_value
                if https_broker is not None and tool.https_credentials is not None
                else None
            ),
        )
        _run_git(
            tool,
            paths,
            environment,
            f"--git-dir={paths.repository}",
            "-c",
            "init.defaultBranch=csk-invalid",
            "init",
            "--bare",
            "--quiet",
            f"--template={paths.template}",
            f"--object-format={lock.object_format}",
            "--ref-format=files",
            limits=_remaining_limits(limits, deadline),
        )
        _remaining_limits(limits, deadline)
        destination = "refs/csk/tag" if tag is not None else "refs/csk/locked"
        source_ref = f"refs/tags/{tag}" if tag is not None else lock.hex
        _run_git(
            tool,
            paths,
            environment,
            *_strict_fetch_args(
                paths,
                tool,
                source,
                f"{source_ref}:{destination}",
                https_broker,
                remote_url=connection.remote_url if connection is not None else None,
            ),
            limits=_remaining_limits(limits, deadline),
        )
        _remaining_limits(limits, deadline)
        _validate_private_repository(paths.repository, lock.object_format)
        _remaining_limits(limits, deadline)
        selected = _read_single_oid(
            paths.repository.joinpath(*destination.split("/")), lock.object_format
        )
        _remaining_limits(limits, deadline)
        snapshot = _prove_repository(
            tool,
            environment,
            paths,
            lock.object_format,
            selected,
            tag,
            _remaining_limits(limits, deadline),
        )
        if time.monotonic() > deadline:
            raise GitAdmissionError(
                SOURCE_UNAVAILABLE,
                "trusted Git admission completed after its deadline",
                failure_class="timeout",
            )
        if tag is not None and snapshot.commit != lock.hex:
            raise GitAdmissionError(
                REF_MOVED, "exact tag terminal commit differs from lock"
            )
        if tag is None and snapshot.commit != lock.hex:
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "locked object is not the selected commit"
            )
        return Snapshot(**{**snapshot.__dict__, "tag_verified": tag is not None})


#: The largest ``ls-remote`` answer the resolver accepts. One advertised ref
#: is two short lines; anything larger is not an answer to our query.
_LS_REMOTE_MAX_BYTES = 65536


def _parse_ls_remote(
    output: bytes, *, wanted: str, ref_kind: str
) -> LockedCommit:
    """Parse one ``ls-remote`` answer into the advertised commit.

    ``wanted`` is the exact full ref (``refs/tags/<name>`` or
    ``refs/heads/<name>``). Only lines naming exactly that ref — or its
    ``^{}`` peeled commit for tags — are evidence; anything else fails
    closed. An annotated tag resolves to its peeled commit.
    """
    if len(output) > _LS_REMOTE_MAX_BYTES:
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "remote ref advertisement is oversized"
        )
    try:
        text = output.decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "remote ref advertisement is not ASCII"
        ) from exc
    direct: str | None = None
    peeled: str | None = None
    for line in text.split("\n"):
        if not line:
            continue
        oid, separator, ref = line.partition("\t")
        if not separator:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "remote ref advertisement is malformed"
            )
        if ref == wanted:
            if direct is not None:
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID,
                    "remote ref advertisement repeats the ref",
                )
            direct = oid
        elif ref_kind == "tag" and ref == f"{wanted}^{{}}":
            if peeled is not None:
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID,
                    "remote ref advertisement repeats the peeled ref",
                )
            peeled = oid
        else:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID,
                "remote ref advertisement names an unrequested ref",
            )
    selected = peeled if peeled is not None else direct
    if selected is None:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "remote ref is not advertised",
            failure_class="ref-missing",
        )
    if _HEX_BY_FORMAT["sha1"].fullmatch(selected) is not None:
        return LockedCommit("sha1", selected)
    if _HEX_BY_FORMAT["sha256"].fullmatch(selected) is not None:
        return LockedCommit("sha256", selected)
    raise GitAdmissionError(
        OBJECT_SEMANTICS_INVALID, "remote ref advertisement names no object id"
    )


def _run_git_ls_remote(
    tool: GitTool,
    paths: _PrivatePaths,
    environment: Mapping[str, str],
    arguments: Sequence[str],
    *,
    limits: Limits,
) -> bytes:
    """Run one ``ls-remote`` under the admission budget, capturing stdout."""
    environment = _operation_trust_environment(paths, tool, environment)
    try:
        completed = subprocess.run(
            git_trust.pinned_command((os.fspath(tool.executable), *arguments), environment),
            cwd=paths.work,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=limits.timeout_seconds,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "private Git resolution timed out",
            failure_class="timeout",
            hints=_git_failure_hints(exc.stderr),
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "private Git resolution failed",
            failure_class=_classify_git_failure_output(exc.stderr),
            hints=_git_failure_hints(exc.stderr),
        ) from exc
    except OSError as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "private Git resolution failed",
            failure_class="unclassified",
        ) from exc
    return completed.stdout


def resolve_network_ref(
    source: RepositorySource,
    ref_kind: str,
    ref_value: str,
    tool: GitTool,
    *,
    limits: Limits = Limits(),
    connection: NetworkEndpoint | None = None,
    select_version_tag: Callable[[tuple[str, ...]], str] | None = None,
) -> LockedCommit:
    """Resolve one tag or branch to its advertised commit, bounded.

    Runs a single ``ls-remote`` for the exact full ref through the admitted
    endpoint with the same tool probe, credential surface, environment
    lockdown and protocol pins as lock-based acquisition. Tag queries fetch
    the exact advertised ref into a private repository and peel it there, so
    the resolver does not rely on a ``^{}`` argv pattern surviving wrappers.
    The returned commit is unproven until the caller acquires and proves it;
    the caller records it into the lock as the resolved ref.
    """
    trust_args = https_trust_args(tool)
    tool = replace(tool, https_trust_args=trust_args)
    deadline = _admission_deadline(limits)
    probe_limits = _remaining_limits(limits, deadline)
    validate_git_tool(
        tool, timeout_seconds=min(10.0, probe_limits.timeout_seconds)
    )
    limits = replace(limits, deadline=deadline)
    _require_network_target(source, connection)
    _require_transport_credentials(source, tool)
    if source.transport not in {"https", "ssh"}:
        raise GitAdmissionError(IDENTITY_INVALID, "network source is invalid")
    if ref_kind not in {"tag", "branch"} or not is_valid_ref_name(ref_value):
        raise GitAdmissionError(
            IDENTITY_INVALID, "network ref kind or name is invalid"
        )
    wanted = f"refs/tags/{ref_value}" if ref_kind == "tag" else f"refs/heads/{ref_value}"
    if select_version_tag is not None:
        if ref_kind != "tag":
            raise GitAdmissionError(IDENTITY_INVALID, "version selection requires tag transport")
        wanted = "refs/tags/v*"
    remote_url = source.git if connection is None else connection.remote_url
    _preflight_ssh(source, tool)
    with (
        _annotate_repository_failure(source.identity),
        tempfile.TemporaryDirectory(prefix="csk-buildrepo-") as raw_root,
    ):
        paths = _make_private_paths(Path(raw_root))
        _remaining_limits(limits, deadline)
        ssh_command = (
            _materialize_ssh_wrapper(paths, tool, source, connection)
            if source.transport == "ssh"
            else None
        )
        https_broker = (
            _materialize_https_broker(
                paths,
                source,
                tool.https_credentials,
                expected_host=connection.host if connection is not None else None,
            )
            if source.transport == "https" and tool.https_credentials is not None
            else None
        )
        environment = _clean_git_environment(
            paths,
            tool,
            source.transport,
            ssh_command=ssh_command,
            https_broker=https_broker,
            https_token=(
                tool.https_credentials.token_value
                if https_broker is not None and tool.https_credentials is not None
                else None
            ),
        )
        if https_broker is not None:
            askpass = os.fspath(https_broker)
        else:
            askpass = "" if tool.askpass is None else os.fspath(tool.askpass)
        output = _run_git_ls_remote(
            tool,
            paths,
            environment,
            (
                "--no-replace-objects",
                "--no-lazy-fetch",
                "--no-optional-locks",
                "-c",
                "protocol.allow=never",
                "-c",
                f"protocol.{source.transport}.allow=always",
                "-c",
                "protocol.version=0",
                "-c",
                "credential.helper=",
                "-c",
                f"core.askPass={askpass}",
                "-c",
                f"core.hooksPath={paths.hooks}",
                "-c",
                "http.followRedirects=false",
                "-c",
                "http.sslVerify=true",
                "-c",
                "http.proxy=",
                "-c",
                "https.proxy=",
                "ls-remote",
                "--quiet",
                "--upload-pack=git-upload-pack",
                "--",
                remote_url,
                wanted,
            ),
            limits=_remaining_limits(limits, deadline),
        )
        _remaining_limits(limits, deadline)
        if select_version_tag is not None:
            if len(output) > _LS_REMOTE_MAX_BYTES:
                raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "version advertisement is oversized")
            direct: dict[str, bytes] = {}
            for line in output.splitlines():
                oid, sep, raw = line.partition(b"\t")
                if not sep or not raw.startswith(b"refs/tags/v"):
                    raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "version advertisement is malformed")
                if not raw.isascii() or raw.endswith(b"^{}"):
                    continue
                tag = raw[len(b"refs/tags/"):].decode("ascii")
                if tag in direct or not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid):
                    raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "version advertisement is ambiguous")
                direct[tag] = line
            selected_tag = select_version_tag(tuple(direct))
            if selected_tag not in direct or not is_valid_ref_name(selected_tag):
                raise GitAdmissionError(IDENTITY_INVALID, "version is not an advertised tag")
            ref_value = selected_tag
            wanted = "refs/tags/" + selected_tag
            output = direct[selected_tag] + b"\n"
        advertised = _parse_ls_remote(output, wanted=wanted, ref_kind=ref_kind)
        if ref_kind == "branch":
            return advertised

        _run_git(
            tool,
            paths,
            environment,
            f"--git-dir={paths.repository}",
            "-c",
            "init.defaultBranch=csk-invalid",
            "init",
            "--bare",
            "--quiet",
            f"--template={paths.template}",
            f"--object-format={advertised.object_format}",
            "--ref-format=files",
            limits=_remaining_limits(limits, deadline),
        )
        _remaining_limits(limits, deadline)
        destination = "refs/csk/resolution"
        _run_git(
            tool,
            paths,
            environment,
            *_strict_fetch_args(
                paths,
                tool,
                source,
                f"{wanted}:{destination}",
                https_broker,
                remote_url=remote_url,
            ),
            limits=_remaining_limits(limits, deadline),
        )
        _remaining_limits(limits, deadline)
        _validate_private_repository(paths.repository, advertised.object_format)
        selected = _read_single_oid(
            paths.repository.joinpath(*destination.split("/")),
            advertised.object_format,
        )
        if selected != advertised.hex:
            raise GitAdmissionError(
                REF_MOVED, "exact tag object changed during ref resolution"
            )
        with _ObjectReader(
            tool,
            environment,
            paths,
            advertised.object_format,
            _remaining_limits(limits, deadline),
        ) as reader:
            commit = _peel_commit(
                reader, selected, ref_value, limits.max_tag_depth
            )
        _remaining_limits(limits, deadline)
        return LockedCommit(advertised.object_format, commit)


def _make_private_paths(root: Path) -> _PrivatePaths:
    paths = _PrivatePaths(
        root=root,
        repository=root / "repo.git",
        work=root / "work",
        home=root / "home",
        config=root / "config",
        template=root / "empty-template",
        hooks=root / "empty-hooks",
        empty_path=root / "empty-path",
        ssh=root / "ssh",
        https=root / "https",
    )
    for path in (
        paths.work,
        paths.home,
        paths.config,
        paths.template,
        paths.hooks,
        paths.empty_path,
        paths.ssh,
        paths.https,
    ):
        path.mkdir(mode=0o700)
    for name in ("global.gitconfig", "system.gitconfig"):
        (root / name).write_bytes(b"")
        (root / name).chmod(0o600)
    return paths


def _clean_discovery_environment() -> dict[str, str]:
    environment = {"LANG": "C", "LC_ALL": "C"}
    for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
        if value := os.environ.get(name):
            environment[name] = value
    return environment


def _write_private_file(path: Path, data: bytes) -> Path:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path


def _wrapper_interpreter() -> Path:
    try:
        interpreter = Path(sys.executable).resolve(strict=True)
        info = interpreter.lstat()
    except OSError as exc:
        raise GitAdmissionError(
            IDENTITY_INVALID, "manager interpreter is unavailable"
        ) from exc
    if not interpreter.is_absolute() or not stat.S_ISREG(info.st_mode):
        raise GitAdmissionError(
            IDENTITY_INVALID, "manager interpreter is not an admitted regular file"
        )
    return interpreter


def _preflight_ssh(source: RepositorySource, tool: GitTool) -> None:
    from .build_ssh import inspect_key

    if source.transport != "ssh" or tool.ssh is None or tool.ssh_credentials is None:
        return
    credentials = validate_operator_ssh_credentials(tool.ssh_credentials)
    result = inspect_key(Path(tool.ssh), credentials.identity, credentials.agent_socket)
    if result.state == "unusable":
        raise GitAdmissionError(
            SSH_CREDENTIAL_UNUSABLE,
            f"cannot fetch {source.identity}; reason: {result.reason}; "
            f"next: run csk config build-ssh doctor {shell_word(source.identity)} and select "
            "a usable private key or a capable operator-managed agent",
            failure_class="auth-unavailable",
            repository=source.identity,
        )


def _materialize_ssh_wrapper(
    paths: _PrivatePaths,
    tool: GitTool,
    source: RepositorySource,
    connection: NetworkEndpoint | None = None,
) -> tuple[str, ...]:
    """Write the protected SSH wrapper and return the argv prefix Git must run.

    The wrapper carries the argv :func:`exact_ssh_command` produced at
    materialization time and refuses to exec unless Git hands it exactly the
    invocation that argv was pinned to.  Nothing is resolved inside the child.
    """

    credentials = tool.ssh_credentials
    if tool.ssh is None or credentials is None or not credentials.selected:
        raise GitAdmissionError(
            SSH_CREDENTIAL_MISSING, "SSH fetch requires operator identity material"
        )
    credentials = validate_operator_ssh_credentials(credentials)
    if credentials.known_hosts is None:
        raise GitAdmissionError(
            SSH_CREDENTIAL_MISSING,
            "SSH build repositories pin StrictHostKeyChecking and require operator "
            f"host keys; pass --build-ssh-known-hosts or set "
            f"{OPERATOR_SSH_KNOWN_HOSTS_ENV}",
        )
    try:
        host_keys = credentials.known_hosts.read_bytes()
    except OSError as exc:
        raise GitAdmissionError(
            IDENTITY_INVALID, "operator known hosts file is unreadable"
        ) from exc
    if len(host_keys) > _MAX_KNOWN_HOSTS_BYTES:
        raise GitAdmissionError(
            IDENTITY_INVALID, "operator known hosts file exceeds the admitted size"
        )
    if connection is None:
        host, repository_path = ssh_endpoint(source)
        connect_port = 22
        invocation_port = None
    else:
        host = connection.ssh_host
        repository_path = connection.repository_path
        connect_port = connection.connect_port
        invocation_port = connection.git_port
    script = paths.ssh / "ssh-wrapper.py"
    policy = SSHPolicy(
        wrapper=script,
        ssh=tool.ssh,
        expected_host=host,
        repository_path=repository_path,
        empty_config=_write_private_file(paths.ssh / "config", b""),
        known_hosts=_write_private_file(paths.ssh / "known_hosts", host_keys),
        empty_known_hosts=_write_private_file(paths.ssh / "empty_known_hosts", b""),
        identity=credentials.identity,
        agent_socket=credentials.agent_socket,
        connect_port=connect_port,
        invocation_port=invocation_port,
    )
    expected = [os.fspath(script)]
    if invocation_port is not None:
        expected.extend(("-p", str(invocation_port)))
    expected.extend((host, f"git-upload-pack '{repository_path}'"))
    command = list(exact_ssh_command(policy, expected))
    execution = (
        "import subprocess\nraise SystemExit(subprocess.call(COMMAND))\n"
        if sys.platform == "win32" else "os.execv(COMMAND[0], COMMAND)\n"
    )
    _write_private_file(
        script,
        (
            "import os, sys\n"
            f"EXPECTED = {json.dumps(expected)}\n"
            f"COMMAND = {json.dumps(command)}\n"
            "if sys.argv != EXPECTED:\n"
            "    sys.stderr.write('csk: refused unexpected ssh invocation\\n')\n"
            "    raise SystemExit(1)\n"
            + execution
        ).encode("utf-8"),
    )
    return (os.fspath(_wrapper_interpreter()), os.fspath(script))


def _materialize_https_broker(
    paths: _PrivatePaths,
    source: RepositorySource,
    credentials: OperatorHTTPSCredentials,
    *,
    expected_host: str | None = None,
) -> Path:
    """Write the manager credential broker for one pinned HTTPS fetch.

    The wrapper and its state file are manager-owned and pinned to one host;
    the state carries the selection, never a secret.  The broker itself is
    :mod:`csk.https_broker`, executed by the admitted manager interpreter, so
    the fingerprinted-or-pinned requirement of the manager profile is met the
    same way the SSH wrapper meets it.
    """

    host = source.identity.split("/", 1)[0] if expected_host is None else expected_host
    if credentials.host != host:
        raise GitAdmissionError(
            CREDENTIAL_POLICY_INVALID,
            "HTTPS credential selection is pinned to another host",
        )
    if credentials.source not in {"keyring", "git-credentials", "env"}:
        raise GitAdmissionError(
            CREDENTIAL_POLICY_INVALID, "HTTPS credential source is not admitted"
        )
    if not credentials.token_value:
        raise GitAdmissionError(
            CREDENTIAL_POLICY_INVALID,
            "HTTPS credential selection resolved to no secret",
        )
    state = _write_private_file(
        paths.https / "broker-state.json",
        json.dumps(
            {"host": credentials.host, "username": credentials.username},
            sort_keys=True,
        ).encode("utf-8"),
    )
    interpreter = _wrapper_interpreter()
    # The fetch environment is deliberately clean, so the wrapper names the
    # manager's own package root rather than relying on an inherited
    # PYTHONPATH.  The root is derived from this module's location — manager
    # state, never a repository or environment value — so an installed
    # manager and a source checkout both resolve the broker.
    package_root = Path(__file__).resolve().parent.parent
    if os.name == "nt":
        wrapper = paths.https / "askpass-broker.bat"
        _write_private_file(
            wrapper,
            (
                "@echo off\r\n"
                f'set "PYTHONPATH={package_root}"\r\n'
                f'"{interpreter}" -m csk.https_broker "{state}" %1\r\n'
            ).encode("utf-8"),
        )
    else:
        wrapper = paths.https / "askpass-broker.sh"
        _write_private_file(
            wrapper,
            (
                "#!/bin/sh\n"
                f'PYTHONPATH="{package_root}" exec "{interpreter}" '
                f'-m csk.https_broker "{state}" "$1"\n'
            ).encode("utf-8"),
        )
    os.chmod(wrapper, 0o700)
    return wrapper


def _operation_trust_environment(
    paths: _PrivatePaths, tool: GitTool, environment: Mapping[str, str],
) -> dict[str, str]:
    try:
        selected = https_trust_args(tool)
        root = Path(tempfile.mkdtemp(prefix="trust-", dir=paths.https))
        return git_trust.materialize_git_trust(root, selected).environment(environment)
    except git_trust.GitTrustError as exc:
        raise GitAdmissionError(exc.code, exc.detail, failure_class="integrity") from exc
    except OSError as exc:
        error = git_trust.GitTrustError(git_trust.INVALID, str(paths.https), "cannot create private CA snapshot")
        raise GitAdmissionError(error.code, error.detail, failure_class="integrity") from exc


def _clean_git_environment(
    paths: _PrivatePaths,
    tool: GitTool,
    transport: str,
    *,
    ssh_command: Sequence[str] | None = None,
    https_broker: Path | None = None,
    https_token: str | None = None,
) -> dict[str, str]:
    trust_environment = _operation_trust_environment(paths, tool, {})
    environment = _clean_discovery_environment()
    environment.update(
        {
            "GIT_CONFIG_GLOBAL": os.fspath(paths.root / "global.gitconfig"),
            "GIT_CONFIG_SYSTEM": os.fspath(paths.root / "system.gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "GIT_PROTOCOL_FROM_USER": "0",
            "GIT_LITERAL_PATHSPECS": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_EXEC_PATH": os.fspath(tool.exec_path),
            "HOME": os.fspath(paths.home),
            "XDG_CONFIG_HOME": os.fspath(paths.config),
            "PATH": os.fspath(paths.empty_path),
        }
    )
    if transport == "ssh" and sys.platform == "win32":
        # Win32-OpenSSH requires PROGRAMDATA before initializing stderr, even
        # for ssh -V. It derives system trust paths from this value: provide
        # an empty private directory, never the ambient system-data location.
        # The -F and known-host pins remain independent defences.
        program_data = paths.ssh / "program-data"
        program_data.mkdir(mode=0o700, exist_ok=True)
        environment["PROGRAMDATA"] = os.fspath(program_data)
    if transport == "https":
        if https_broker is not None:
            environment["GIT_ASKPASS"] = os.fspath(https_broker)
            if https_token is not None:
                # The secret rides only in the fetch children's environment —
                # the standard askpass shape.  It never reaches a compiler
                # environment, receipt, marker, or diagnostic.
                environment[HTTPS_BROKER_TOKEN_ENV] = https_token
        elif tool.askpass is not None:
            environment["GIT_ASKPASS"] = os.fspath(tool.askpass)
    if transport == "ssh" and ssh_command is not None:
        # GIT_SSH_COMMAND rather than GIT_SSH: Git runs it through its
        # compiled-in shell and appends the host and upload-pack arguments as
        # real argv, so the wrapper observes exactly the invocation
        # exact_ssh_command pinned, on both macOS and Windows.  GIT_SSH would
        # need a per-platform executable stub and a shebang the empty PATH
        # cannot resolve.
        environment.update(
            {
                "GIT_SSH_COMMAND": " ".join(shlex.quote(part) for part in ssh_command),
                "GIT_SSH_VARIANT": "ssh",
            }
        )
    return {**environment, **trust_environment}


def _strict_fetch_args(
    paths: _PrivatePaths,
    tool: GitTool,
    source: RepositorySource,
    refspec: str,
    https_broker: Path | None = None,
    *,
    remote_url: str | None = None,
) -> tuple[str, ...]:
    # core.askPass overrides GIT_ASKPASS, so the broker must win here too.
    if https_broker is not None:
        askpass = os.fspath(https_broker)
    else:
        askpass = "" if tool.askpass is None else os.fspath(tool.askpass)
    return (
        f"--git-dir={paths.repository}",
        "--no-replace-objects",
        "--no-lazy-fetch",
        "--no-optional-locks",
        "-c",
        "protocol.allow=never",
        "-c",
        f"protocol.{source.transport}.allow=always",
        "-c",
        "protocol.version=0",
        "-c",
        "credential.helper=",
        "-c",
        f"core.askPass={askpass}",
        "-c",
        f"core.hooksPath={paths.hooks}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "fetch.recurseSubmodules=false",
        "-c",
        "maintenance.auto=false",
        "-c",
        "fetch.writeCommitGraph=false",
        "-c",
        "fetch.fsckObjects=true",
        "-c",
        "transfer.fsckObjects=true",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.proxy=",
        "-c",
        "https.proxy=",
        "fetch",
        "--quiet",
        "--atomic",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-auto-maintenance",
        "--no-write-fetch-head",
        "--no-write-commit-graph",
        "--refmap=",
        "--jobs=1",
        "--upload-pack=git-upload-pack",
        "--",
        source.git if remote_url is None else remote_url,
        refspec,
    )


def _run_git(
    tool: GitTool,
    paths: _PrivatePaths,
    environment: Mapping[str, str],
    *arguments: str,
    limits: Limits,
) -> None:
    environment = _operation_trust_environment(paths, tool, environment)
    try:
        subprocess.run(
            git_trust.pinned_command((os.fspath(tool.executable), *arguments), environment),
            cwd=paths.work,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=limits.timeout_seconds,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "private Git operation timed out",
            failure_class="timeout",
            hints=_git_failure_hints(exc.stderr),
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            "private Git operation failed",
            failure_class=_classify_git_failure_output(exc.stderr),
            hints=_git_failure_hints(exc.stderr),
        ) from exc
    except OSError as exc:
        operation = "initialization" if "init" in arguments else "fetch"
        raise GitAdmissionError(
            SOURCE_UNAVAILABLE,
            f"private Git {operation} failed",
            failure_class="unclassified",
        ) from exc


# Hints are fixed identifiers, never captured stderr or authentication evidence.
# They supplement the terminal outcome without changing fallback eligibility.
def _git_failure_hints(output: bytes | str | None) -> tuple[str, ...]:
    if isinstance(output, bytes):
        output = output.decode("utf-8", "replace")
    if not isinstance(output, str):
        return ()
    hints: list[str] = []
    for raw in output.lower().split("\n"):
        record = raw.removesuffix("\r").strip()
        if record.startswith("remote:"):
            continue
        if re.fullmatch(r"sign_and_send_pubkey: signing failed(?: for .+|: .+)", record):
            if record.endswith(": agent refused operation"):
                hint = "ssh-agent-refused"
            elif record.endswith(": device not found"):
                hint = "ssh-device-missing"
            elif record.endswith(": invalid format"):
                hint = "ssh-token-not-signed"
            elif re.search(r": incorrect passphrase supplied(?: to decrypt private key)?$", record):
                hint = "ssh-pin-unavailable"
            else:
                hint = "ssh-signing-failed"
        elif re.fullmatch(r'load key "[^"\n]+\.pub": .+', record):
            hint = "ssh-pinned-key-not-loaded"
        elif re.fullmatch(
            r"load key .+: (?:incorrect passphrase supplied to decrypt private key|invalid format)",
            record,
        ):
            hint = "ssh-key-load-failed"
        elif re.fullmatch(r"warning: identity file .+ not accessible(?:[.:].*)?", record):
            hint = "ssh-identity-inaccessible"
        else:
            continue
        if hint not in hints:
            hints.append(hint)
    return tuple(hints)


# A failing ``git fetch`` prints a transport envelope: the transport's own
# outcome record(s), the remote server's relayed payload (``remote:``
# lines), client-side diagnostics, and git's advisory footer.  Only outcome
# records are classification evidence; other records may supply fixed hints.
# Real envelopes
# captured through the production lane (git 2.50.1, curl 8.7.1,
# OpenSSH 10.3; the partition test and the real-server regressions pin
# this derivation):
#
#     ssh: connect to host example.org port 22: Connection refused
#     fatal: Could not read from remote repository.
#
#     Please make sure you have the correct access rights
#     and the repository exists.
#
#     remote: <html>…</html>
#     fatal: unable to access '…': The requested URL returned error: 503
#
#     error: unable to read askpass response from '…'
#     fatal: could not read Username for '…': terminal prompts disabled
#
#     sign_and_send_pubkey: signing failed for ED25519 "…" from agent: …
#     git@example.org: Permission denied (publickey).
#
# ``remote:`` content is the remote server's payload relayed verbatim, so it
# is attacker-controlled by definition: it is never evidence, and it is
# never a conflict either, because an attacker who can put bytes in a
# response body could otherwise suppress a fallback at will.  Diagnostics
# (askpass errors, signing failures, host-key warning blocks) state why a
# helper step failed and may supply hints; the terminal outcome record states the
# transport outcome; all evidence records must agree on one class. Unknown and
# future output carries no positive outcome and is ignored; conflict means
# two evidence-bearing records disagreeing, and no evidence at all fails
# closed to unclassified.
#
# The evidence frames match the curl 8 / OpenSSH 9-10 record generation
# (verified on curl 8.7.1, git 2.50.1, OpenSSH 10.3, plus the refused
# spelling git 2.55.0.windows.5 and the OpenSSL verification result git
# 2.56.0.windows.2 write); older tool prose fails closed by design.


def _evidence_class(record: str) -> str | None:
    """Return the failure class when ``record`` states a transport outcome.

    The match is always an anchored full-line frame generated by git, curl
    or ssh itself. Relayed ``remote:`` payloads are ignored. Quoted URL
    and ref interiors are not classification evidence. Unframed helper
    diagnostics may supply hints separately, never a transport class.
    """

    if re.fullmatch(r"fatal: couldn't find remote ref .+", record):
        return "ref-moved"
    if re.fullmatch(r"fatal: repository '[^']+' not found", record):
        return "identity"
    if re.fullmatch(
        r"fatal: unable to access 'https://[^']+': ssl certificate problem: .+",
        record,
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': server certificate verification failed.*",
        record,
    ) or re.fullmatch(
        # GnuTLS/libcurl 8.18 names the local verification failure explicitly.
        # Require the captured signer failure and complete CA/CRL frame;
        # unknown SSL errors must not become TLS evidence.
        r"fatal: unable to access 'https://[^']+': ssl certificate verification "
        r"failed: certificate signer not trusted\. \(cafile: [^\r\n]+ crlfile: none\)",
        record,
    ) or re.fullmatch(
        # curl's OpenSSL backend also renders SSL_get_verify_result via
        # X509_verify_cert_error_string, followed by the nonzero result code
        # (lib/vtls/openssl.c, Curl_ossl_check_peer_cert). These are local
        # verification values, not peer-supplied certificate text. Keep the
        # quoted URL interior separate and require the entire client frame;
        # remote-prefixed bodies are discarded before this function runs.
        r"fatal: unable to access 'https://[^']+': ssl certificate openssl "
        r"verify result: [^()\r\n]+ \([1-9][0-9]*\)",
        record,
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': schannel: .+",
        record,
    ):
        return "tls"
    if record == "host key verification failed." or re.fullmatch(
        r"no (?:ed25519|ecdsa|rsa|dsa) host key is known for [^ ]+ and you have requested strict checking\.",
        record,
    ):
        return "host-key"
    # The parenthesised list is the server's continuable-methods offer
    # (RFC 4252): client-side PreferredAuthentications does not change what
    # the server offers, so a password-only or keyboard-interactive-only
    # server still rejects authentication explicitly.  The alphabet covers
    # every registered method name; anything else fails closed.
    if re.fullmatch(
        r"permission denied \([a-z0-9,-]+\)\.", record
    ) or re.fullmatch(
        r"[a-z0-9._-]+@[a-z0-9][a-z0-9.-]*: permission denied "
        r"\([a-z0-9,-]+\)\.",
        record,
    ) or re.fullmatch(
        r"no supported authentication methods available \(server sent: [a-z0-9, ]+\)",
        record,
    ):
        return "ssh-auth-rejected"
    if re.fullmatch(
        r"ssh: could not resolve hostname [a-z0-9][a-z0-9.-]*: .+", record
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': could not resolve host: [a-z0-9][a-z0-9.-]*",
        record,
    ):
        return "dns"
    if re.fullmatch(
        r"ssh: connect to host [a-z0-9][a-z0-9.-]* port [0-9]+: connection refused",
        record,
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': failed to connect to [a-z0-9][a-z0-9.-]* port [0-9]+ after [0-9]+ ms: (?:couldn't|could not) connect to server",
        record,
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': failed to connect to "
        r"[a-z0-9][a-z0-9.-]*:[0-9]+ after [0-9]+ ms: could not connect to server",
        record,
    ):
        return "connection-refused"
    if re.fullmatch(
        r"ssh: connect to host [a-z0-9][a-z0-9.-]* port [0-9]+: (?:connection timed out|operation timed out)",
        record,
    ) or re.fullmatch(
        r"fatal: unable to access 'https://[^']+': failed to connect to [a-z0-9][a-z0-9.-]* port [0-9]+ after [0-9]+ ms: connection timed out",
        record,
    ):
        return "timeout"
    if re.fullmatch(
        r"fatal: could not read username for 'https://[^']+': terminal prompts disabled",
        record,
    ):
        return "auth-unavailable"
    # Git's HTTP layer prints this when the server rejects presented
    # credentials: curl consumes the 401 status itself, so the status never
    # renders and the record states only the rejection.  The framed form is
    # current git prose (observed through the production broker); the bare
    # form is older git prose.  The class is the generic explicit rejection.
    if re.fullmatch(
        r"fatal: authentication failed for '[^']+'", record
    ) or record == ("fatal: authentication failed"):
        return "auth-rejected"
    if re.fullmatch(
        r"warning: redirecting to 'https://[^']+'", record
    ) or re.fullmatch(
        # Legacy cloning also permits HTTP; this changes diagnostics, not admission.
        r"fatal: unable to access 'https?://[^']+': the requested url returned error: 3[0-9]{2}",
        record,
    ):
        return "redirect"
    # No 404 alternative: a real info/refs 404 renders as
    # ``fatal: repository '…' not found`` (identity) and a real POST 404 as
    # ``error: RPC failed; HTTP 404 …`` (ignored, hence unclassified); both
    # fail closed, so the unreachable ``returned error: 404`` alternative is
    # dropped rather than kept.
    status = re.fullmatch(
        r"fatal: unable to access 'https://[^']+': the requested url returned error: (401|403|502|503|504)",
        record,
    )
    if status is not None:
        return f"http-{status.group(1)}"
    if re.fullmatch(
        r"error: (?:corrupt object [0-9a-f]{4,64}(?:; .*)?|object file '[^']+' is empty)",
        record,
    ) or re.fullmatch(r"fatal: fsck error found in pack.*", record):
        return "integrity"
    return None


def _classify_git_failure_output(output: bytes | str | None) -> str:
    """Classify complete Git protocol records, never arbitrary child text.

    Git does not expose a typed HTTP response through ``subprocess``.  Every
    non-blank stderr line is therefore either an anchored transport outcome
    record (evidence, see :func:`_evidence_class`) or it is ignored: server
    relay, client-side diagnostics, the advisory footer, and unknown or
    future output all carry no transport outcome.  The output classifies
    only when at least one evidence record exists and every evidence record
    agrees on one class; disagreeing evidence, and no evidence at all, fail
    closed to unclassified.  Bare status tokens, repository names, URLs and
    object paths are deliberately not evidence: those values may be
    controlled by the endpoint or repository.
    """

    if isinstance(output, bytes):
        text = output.decode("utf-8", "replace").lower()
    elif isinstance(output, str):
        text = output.lower()
    else:
        return "unclassified"

    records: list[str] = []
    # Split the envelope the way git writes it: git echoes an HTTP error
    # body as ``remote:`` lines splitting on LF only, re-prefixing each
    # LF-separated part.  ``str.splitlines()`` also breaks on CR, VT, FF
    # and other boundaries, so a body containing ``foo\\r<evidence>`` would
    # tear one prefixed physical line into an ignored fragment plus a bare
    # evidence record the tool never wrote.  Splitting on LF only, with one
    # trailing CR stripped per line for the CRLF bodies git re-prefixes,
    # keeps every ``remote:``-prefixed physical line prefixed.
    for raw in text.split("\n"):
        line = raw.removesuffix("\r")
        record = line.strip()
        if not record:
            continue
        if record.startswith("remote:"):
            continue
        evidence = _evidence_class(record)
        if evidence is not None:
            records.append(evidence)
    if not records or len(set(records)) != 1:
        return "unclassified"
    return records[0]


def _validate_private_repository(repository: Path, object_format: str) -> None:
    allowed = {"HEAD", "config", "objects", "refs"}
    try:
        entries = list(repository.iterdir())
    except OSError as exc:
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "private repository is unreadable"
        ) from exc
    if any(entry.name not in allowed or entry.is_symlink() for entry in entries):
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "private repository contains unexpected state"
        )
    forbidden = (
        "FETCH_HEAD",
        "shallow",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "info/grafts",
        "objects/info/commit-graph",
        "objects/pack/multi-pack-index",
        "refs/replace",
    )
    if any(repository.joinpath(*name.split("/")).exists() for name in forbidden):
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "private repository contains forbidden state"
        )
    try:
        config = (repository / "config").read_bytes().lower()
    except OSError as exc:
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "private repository config is unreadable"
        ) from exc
    if object_format == "sha256" and b"objectformat = sha256" not in config:
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "private repository object format is invalid"
        )


def _valid_oid(value: str, object_format: str) -> bool:
    expression = _HEX_BY_FORMAT.get(object_format)
    return expression is not None and expression.fullmatch(value) is not None


def _read_single_oid(path: Path, object_format: str) -> str:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "manager destination ref is invalid"
        ) from exc
    try:
        value = payload.removesuffix(b"\n").removesuffix(b"\r").decode(
            "ascii", "strict"
        )
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(
            INCOMPLETE_SOURCE, "manager destination ref is invalid"
        ) from exc
    if len(payload) > 66 or not _valid_oid(value, object_format):
        raise GitAdmissionError(INCOMPLETE_SOURCE, "manager destination ref is invalid")
    return value


class _ObjectReader:
    def __init__(
        self,
        tool: GitTool,
        environment: Mapping[str, str],
        paths: _PrivatePaths,
        object_format: str,
        limits: Limits,
    ) -> None:
        arguments = (
            os.fspath(tool.executable),
            f"--git-dir={paths.repository}",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--no-optional-locks",
            "-c",
            f"core.hooksPath={paths.hooks}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "maintenance.auto=false",
            "cat-file",
            "--batch=%(objectname) %(objecttype) %(objectsize)",
        )
        environment = _operation_trust_environment(paths, tool, environment)
        try:
            self._process = subprocess.Popen(
                git_trust.pinned_command(arguments, environment),
                cwd=paths.work,
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "object reader could not start"
            ) from exc
        if self._process.stdin is None or self._process.stdout is None:
            self._process.kill()
            for stream in (self._process.stdin, self._process.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "object reader pipes are unavailable"
            )
        self._stdin: IO[bytes] = self._process.stdin
        self._stdout: IO[bytes] = self._process.stdout
        self._format = object_format
        self._limits = limits
        self._count = 0
        self._expanded = 0
        self._cache: dict[str, _RawObject] = {}
        self._timed_out = False
        self._deadline = limits.deadline
        timer_seconds = limits.timeout_seconds
        if self._deadline is not None:
            timer_seconds = min(timer_seconds, self._deadline - time.monotonic())
        if timer_seconds <= 0:
            self._timed_out = True
            self._process.kill()
        self._timer = threading.Timer(timer_seconds, self._kill_for_timeout)
        self._timer.daemon = True
        if not self._timed_out:
            self._timer.start()

    def _kill_for_timeout(self) -> None:
        self._timed_out = True
        try:
            self._process.kill()
        except OSError:
            # A cleanly exiting reader is not a timeout by itself.  The flag
            # is checked only after the protocol has been drained.
            pass

    def _ensure_before_deadline(self) -> None:
        if self._timed_out or (
            self._deadline is not None and time.monotonic() > self._deadline
        ):
            raise GitAdmissionError(
                SOURCE_UNAVAILABLE,
                "object proof exceeded the trusted Git admission deadline",
                failure_class="timeout",
            )

    def _terminate(self) -> None:
        try:
            self._process.kill()
        except OSError:
            pass
        try:
            self._process.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def __enter__(self) -> _ObjectReader:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        try:
            self.close()
        except Exception:
            if _value is None:
                raise

    def _read_exact(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            chunk = self._stdout.read(size - len(data))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    def read(self, oid: str) -> _RawObject:
        self._ensure_before_deadline()
        cached = self._cache.get(oid)
        if cached is not None:
            return cached
        if not _valid_oid(oid, self._format) or self._count >= self._limits.max_objects:
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "invalid or excessive object request"
            )
        try:
            self._stdin.write(oid.encode("ascii") + b"\n")
            self._stdin.flush()
            header = self._stdout.readline(257)
        except OSError as exc:
            self._ensure_before_deadline()
            raise GitAdmissionError(INCOMPLETE_SOURCE, "object request failed") from exc
        self._ensure_before_deadline()
        if not header.endswith(b"\n") or len(header) > 256:
            raise GitAdmissionError(INCOMPLETE_SOURCE, "malformed object header")
        try:
            parts = header[:-1].decode("ascii", "strict").split(" ")
        except UnicodeDecodeError as exc:
            self._ensure_before_deadline()
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "malformed object response"
            ) from exc
        if (
            len(parts) != 3
            or parts[0] != oid
            or parts[1] not in {"commit", "tag", "tree", "blob"}
        ):
            raise GitAdmissionError(INCOMPLETE_SOURCE, "malformed object response")
        size_text = parts[2]
        if not size_text.isdecimal() or (
            len(size_text) > 1 and size_text.startswith("0")
        ):
            raise GitAdmissionError(INCOMPLETE_SOURCE, "non-canonical object size")
        size = int(size_text)
        if (
            size > self._limits.max_object_bytes
            or self._expanded + size > self._limits.max_expanded_bytes
        ):
            raise GitAdmissionError(INCOMPLETE_SOURCE, "object size limit exceeded")
        data = self._read_exact(size)
        terminator = self._read_exact(1)
        self._ensure_before_deadline()
        if len(data) != size or terminator != b"\n":
            raise GitAdmissionError(INCOMPLETE_SOURCE, "truncated or malformed object")
        if _compute_oid(self._format, parts[1], data) != oid:
            raise GitAdmissionError(INCOMPLETE_SOURCE, "object identity mismatch")
        result = _RawObject(oid=oid, kind=parts[1], data=data)
        self._count += 1
        self._expanded += size
        self._cache[oid] = result
        return result

    def close(self) -> None:
        if self._process.stdin is None:
            return
        try:
            self._close_guarded()
        finally:
            # The stdout pipe stays open for the trailing read and must
            # close on every path; a leaked pipe warns at GC time, which
            # lands inside whatever test happens to be running then.
            try:
                self._stdout.close()
            except (OSError, ValueError):
                pass

    def _close_guarded(self) -> None:
        try:
            self._stdin.close()
            trailing = self._stdout.read(2)
        except (OSError, ValueError) as exc:
            self._terminate()
            self._process.stdin = None
            self._timer.cancel()
            if self._timed_out or (
                self._deadline is not None and time.monotonic() > self._deadline
            ):
                raise GitAdmissionError(
                    SOURCE_UNAVAILABLE,
                    "object proof exceeded the trusted Git admission deadline",
                    failure_class="timeout",
                ) from exc
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "object reader could not close"
            ) from exc
        wait_timeout = 10.0
        if self._deadline is not None:
            wait_timeout = max(0.01, self._deadline - time.monotonic())
        try:
            status = self._process.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired as exc:
            self._terminate()
            self._process.stdin = None
            self._timer.cancel()
            if self._timed_out or (
                self._deadline is not None and time.monotonic() > self._deadline
            ):
                raise GitAdmissionError(
                    SOURCE_UNAVAILABLE,
                    "object proof exceeded the trusted Git admission deadline",
                    failure_class="timeout",
                ) from exc
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "object reader did not terminate"
            ) from exc
        self._process.stdin = None
        self._timer.cancel()
        if self._timed_out or (
            self._deadline is not None and time.monotonic() > self._deadline
        ):
            raise GitAdmissionError(
                SOURCE_UNAVAILABLE,
                "object proof exceeded the trusted Git admission deadline",
                failure_class="timeout",
            )
        if status != 0 or trailing:
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "object reader did not terminate cleanly"
            )


def _compute_oid(object_format: str, kind: str, data: bytes) -> str:
    digest = (
        hashlib.sha1() if object_format == "sha1" else hashlib.sha256()
    )  # noqa: S324 -- Git protocol SHA-1.
    digest.update(f"{kind} {len(data)}".encode("ascii") + b"\0")
    digest.update(data)
    return digest.hexdigest()


def _prove_repository(
    tool: GitTool,
    environment: Mapping[str, str],
    paths: _PrivatePaths,
    object_format: str,
    selected: str,
    exact_tag: str | None,
    limits: Limits,
) -> Snapshot:
    with _ObjectReader(tool, environment, paths, object_format, limits) as reader:
        commit = _peel_commit(reader, selected, exact_tag, limits.max_tag_depth)
        raw_commit = reader.read(commit)
        tag_bytes = reader.read(selected).data if selected != commit else b""
        tree = _parse_commit(raw_commit, object_format)
        files: list[SnapshotFile] = []
        _walk_tree(reader, tree, "", 0, limits, {}, files)
    files.sort(key=lambda item: item.path.encode("utf-8"))
    canonical = _frame_snapshot(files)
    return Snapshot(
        object_format=object_format,
        commit=commit,
        files=tuple(files),
        commit_object=raw_commit.data,
        tag_object=tag_bytes,
        canonical_bytes=canonical,
        digest="sha256:" + hashlib.sha256(canonical).hexdigest(),
    )


def _peel_commit(
    reader: _ObjectReader, oid: str, exact_tag: str | None, max_depth: int
) -> str:
    seen: set[str] = set()
    annotated = 0
    while True:
        if oid in seen:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "tag chain is cyclic")
        seen.add(oid)
        obj = reader.read(oid)
        if obj.kind == "commit":
            return oid
        if obj.kind == "tag" and exact_tag is None and annotated == 0:
            raise GitAdmissionError(
                LOCKED_TAG_OBJECT,
                "locked object is an annotated tag object instead of a commit; "
                "run csk upgrade to refresh the lock",
                failure_class="integrity",
            )
        if obj.kind != "tag" or annotated >= max_depth:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID,
                "selected object is not a bounded commit/tag chain",
            )
        target, target_type, name = _parse_tag(obj, reader._format)
        if annotated == 0 and exact_tag is not None and name != exact_tag:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "outer annotated tag name mismatch"
            )
        target_object = reader.read(target)
        if target_object.kind != target_type:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "annotated tag target type mismatch"
            )
        oid = target
        annotated += 1


@dataclass(frozen=True)
class _ObjectHeader:
    key: str
    value: str
    continuation: bool = False


def _parse_headers(data: bytes) -> list[_ObjectHeader]:
    separator = data.find(b"\n\n")
    if b"\0" in data or separator < 0 or b"\r" in data[:separator]:
        raise ValueError("invalid object headers")
    headers: list[_ObjectHeader] = []
    for line in data[:separator].split(b"\n"):
        if not line:
            raise ValueError("empty object header")
        if line.startswith(b" "):
            if not headers:
                raise ValueError("orphan continuation")
            headers.append(
                _ObjectHeader("", line[1:].decode("utf-8", "surrogateescape"), True)
            )
            continue
        space = line.find(b" ")
        if space <= 0:
            raise ValueError("malformed object header")
        key = line[:space].decode("ascii", "strict")
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", key) is None:
            raise ValueError("invalid object header key")
        headers.append(
            _ObjectHeader(key, line[space + 1 :].decode("utf-8", "surrogateescape"))
        )
    return headers


def _parse_commit(obj: _RawObject, object_format: str) -> str:
    if obj.kind != "commit":
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "terminal object is not a commit"
        )
    try:
        headers = _parse_headers(obj.data)
    except (ValueError, UnicodeError) as exc:
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "invalid commit headers"
        ) from exc
    if (
        len(headers) < 3
        or headers[0].continuation
        or headers[0].key != "tree"
        or not _valid_oid(headers[0].value, object_format)
    ):
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "commit tree header is invalid"
        )
    index = 1
    while (
        index < len(headers)
        and not headers[index].continuation
        and headers[index].key == "parent"
    ):
        if not _valid_oid(headers[index].value, object_format):
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "commit parent is invalid"
            )
        index += 1
    for required in ("author", "committer"):
        if (
            index >= len(headers)
            or headers[index].continuation
            or headers[index].key != required
            or not headers[index].value
        ):
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "commit required header is invalid"
            )
        index += 1
    structural = {"tree", "parent", "author", "committer"}
    last_extra = False
    for header in headers[index:]:
        if header.continuation:
            if not last_extra:
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID, "invalid commit continuation"
                )
            continue
        if header.key in structural:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "duplicate or misplaced commit header"
            )
        last_extra = True
    return headers[0].value


def _parse_tag(obj: _RawObject, object_format: str) -> tuple[str, str, str]:
    try:
        headers = _parse_headers(obj.data)
    except (ValueError, UnicodeError) as exc:
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "invalid tag headers"
        ) from exc
    required = ("object", "type", "tag")
    if len(headers) < 3 or any(
        headers[index].continuation
        or headers[index].key != key
        or not headers[index].value
        for index, key in enumerate(required)
    ):
        raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "invalid tag header order")
    target, target_type, name = headers[0].value, headers[1].value, headers[2].value
    if (
        not _valid_oid(target, object_format)
        or target_type not in {"commit", "tag"}
        or not is_valid_ref_name(name)
    ):
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "invalid annotated tag semantics"
        )
    index = 3
    if (
        index < len(headers)
        and not headers[index].continuation
        and headers[index].key == "tagger"
    ):
        if not headers[index].value:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "empty tagger")
        index += 1
    structural = {"object", "type", "tag", "tagger"}
    last_extra = False
    for header in headers[index:]:
        if header.continuation:
            if not last_extra:
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID, "invalid tag continuation"
                )
            continue
        if header.key in structural:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "duplicate tag header")
        last_extra = True
    return target, target_type, name


def _walk_tree(
    reader: _ObjectReader,
    oid: str,
    prefix: str,
    depth: int,
    limits: Limits,
    seen_paths: dict[str, str],
    files: list[SnapshotFile],
) -> None:
    if depth > limits.max_tree_depth:
        raise GitAdmissionError(INCOMPLETE_SOURCE, "tree depth limit exceeded")
    obj = reader.read(oid)
    if obj.kind != "tree":
        raise GitAdmissionError(
            OBJECT_SEMANTICS_INVALID, "tree entry target type mismatch"
        )
    oid_bytes = 20 if reader._format == "sha1" else 32
    offset = 0
    local_names: set[str] = set()
    previous_sort_key: bytes | None = None
    while offset < len(obj.data):
        space = obj.data.find(b" ", offset)
        nul = obj.data.find(b"\0", offset)
        if space <= offset or nul <= space + 1 or nul + 1 + oid_bytes > len(obj.data):
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "malformed tree")
        mode = obj.data[offset:space].decode("ascii", "strict")
        name_bytes = obj.data[space + 1 : nul]
        try:
            name = name_bytes.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "tree path is not valid UTF-8"
            ) from exc
        if not name or name in {".", ".."} or "/" in name or "\0" in name:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "invalid tree component")
        local_key = unicodedata.normalize("NFC", name).casefold()
        if local_key in local_names:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "platform-colliding tree names"
            )
        local_names.add(local_key)
        sort_key = name_bytes + (b"/" if mode == "40000" else b"")
        if previous_sort_key is not None and previous_sort_key >= sort_key:
            raise GitAdmissionError(
                OBJECT_SEMANTICS_INVALID, "tree entries are not uniquely sorted"
            )
        previous_sort_key = sort_key
        child = obj.data[nul + 1 : nul + 1 + oid_bytes].hex()
        offset = nul + 1 + oid_bytes
        path = f"{prefix}/{name}" if prefix else name
        if len(path.encode("utf-8")) > limits.max_path_bytes:
            raise GitAdmissionError(INCOMPLETE_SOURCE, "path length limit exceeded")
        collision = unicodedata.normalize("NFC", path).casefold()
        if collision in seen_paths and seen_paths[collision] != path:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "platform path collision")
        seen_paths[collision] = path
        if mode == "40000":
            _walk_tree(reader, child, path, depth + 1, limits, seen_paths, files)
        elif mode in {"100644", "100755"}:
            blob = reader.read(child)
            if blob.kind != "blob":
                raise GitAdmissionError(
                    OBJECT_SEMANTICS_INVALID, "blob entry target type mismatch"
                )
            if _is_lfs_pointer(blob.data):
                raise GitAdmissionError(
                    LFS_UNSUPPORTED, "reachable Git LFS pointer is unsupported"
                )
            if len(files) >= limits.max_files:
                raise GitAdmissionError(INCOMPLETE_SOURCE, "file count limit exceeded")
            files.append(
                SnapshotFile(path=path, content=blob.data, executable=mode == "100755")
            )
        else:
            raise GitAdmissionError(OBJECT_SEMANTICS_INVALID, "unsupported tree mode")


def _frame_snapshot(files: Sequence[SnapshotFile]) -> bytes:
    framed = bytearray(b"curator-build-source-v1\0")
    for item in files:
        path = item.path.encode("utf-8")
        framed.extend(b"F")
        framed.extend(struct.pack(">Q", len(path)))
        framed.extend(path)
        framed.extend(struct.pack(">Q", len(item.content)))
        framed.extend(item.content)
    return bytes(framed)


def _is_lfs_pointer(data: bytes) -> bool:
    if not data or len(data) >= 1024:
        return False
    try:
        lines = data.decode("utf-8", "strict").strip().splitlines()
    except UnicodeDecodeError:
        return False
    state = 0
    priorities: dict[str, str] = {}
    versions = {
        "https://git-lfs.github.com/spec/v1",
        "https://hawser.github.com/spec/v1",
        "http://git-media.io/v/2",
    }
    for line in lines:
        if not line:
            continue
        try:
            key, value = line.split(" ", 1)
        except ValueError:
            return False
        if state == 3:
            return False
        if key == "version":
            if state != 0 or value not in versions:
                return False
            state = 1
        elif key == "oid":
            if (
                state != 1
                or not value.startswith("sha256:")
                or _HEX_BY_FORMAT["sha256"].fullmatch(value[7:]) is None
            ):
                return False
            state = 2
        elif key == "size":
            if state != 2 or re.fullmatch(r"\+?[0-9]+", value) is None:
                return False
            state = 3
        else:
            match = re.fullmatch(r"ext-([0-9])-([A-Za-z0-9_][^ ]*)", key)
            if (
                match is None
                or not value.startswith("sha256:")
                or _HEX_BY_FORMAT["sha256"].fullmatch(value[7:]) is None
            ):
                return False
            priority = match.group(1)
            if priority in priorities and priorities[priority] != key:
                return False
            priorities[priority] = key
    return state == 3


def admit_local(
    path: Path,
    tool: GitTool,
    *,
    limits: Limits = Limits(),
    after_object_copy: Callable[[], None] | None = None,
) -> Snapshot:
    validate_git_tool(tool)
    try:
        root_info = path.lstat()
    except OSError as exc:
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local selection is unavailable"
        ) from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local selection is not a link-free directory"
        )
    git_dir = path / ".git"
    try:
        git_info = git_dir.lstat()
    except OSError as exc:
        if _looks_bare(path):
            raise GitAdmissionError(
                LOCAL_BARE_UNSUPPORTED, "bare local repository is unsupported"
            ) from exc
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local .git directory is missing"
        ) from exc
    if stat.S_ISREG(git_info.st_mode):
        raise GitAdmissionError(
            LOCAL_GITFILE_UNSUPPORTED, "local .git gitfile is unsupported"
        )
    if stat.S_ISLNK(git_info.st_mode) or not stat.S_ISDIR(git_info.st_mode):
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local .git is not an ordinary directory"
        )
    if any(
        (git_dir / name).exists()
        for name in ("commondir", "worktrees", "config.worktree")
    ):
        raise GitAdmissionError(
            LOCAL_LINKED_UNSUPPORTED, "linked worktree state is unsupported"
        )
    config_data, config_proof = _read_proved_file(git_dir / "config", 1 << 20)
    object_format = _parse_local_config(config_data)
    selected, ref_proofs = _read_local_head(git_dir, object_format)
    proofs = [config_proof, *ref_proofs]
    private_root = Path(tempfile.mkdtemp(prefix="csk-buildrepo-local-"))
    try:
        paths = _make_private_paths(private_root)
        environment = _clean_git_environment(paths, tool, "")
        _run_git(
            tool,
            paths,
            environment,
            f"--git-dir={paths.repository}",
            "-c",
            "init.defaultBranch=csk-invalid",
            "init",
            "--bare",
            "--quiet",
            f"--template={paths.template}",
            f"--object-format={object_format}",
            "--ref-format=files",
            limits=limits,
        )
        source_inventory = _object_inventory(git_dir / "objects")
        object_proofs = _copy_local_objects(
            git_dir / "objects", paths.repository / "objects", object_format, limits
        )
        proofs.extend(object_proofs)
        if after_object_copy is not None:
            after_object_copy()
        if _object_inventory(git_dir / "objects") != source_inventory:
            raise GitAdmissionError(
                LOCAL_LAYOUT_UNSAFE, "local object inventory changed during admission"
            )
        _validate_local_administration(git_dir, object_format)
        for proof in proofs:
            _recheck_proof(proof)
        _seal_object_store(paths.repository / "objects")
        snapshot = _prove_repository(
            tool, environment, paths, object_format, selected, None, limits
        )
        for proof in proofs:
            _recheck_proof(proof)
    finally:
        # Reporting instead of raising keeps a failed removal from replacing an
        # admission diagnostic that is already propagating out of the body.
        cleanup_failure = _remove_private_root(private_root)
    if cleanup_failure is not None:
        raise GitAdmissionError(
            LOCAL_CLEANUP_FAILED,
            f"private local admission state could not be removed: {cleanup_failure}",
        ) from cleanup_failure
    return snapshot


def _looks_bare(path: Path) -> bool:
    return all((path / name).exists() for name in ("HEAD", "config", "objects", "refs"))


def _parse_local_config(data: bytes) -> str:
    if len(data) > 1 << 20 or data.startswith(b"\xef\xbb\xbf") or b"\0" in data:
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "local Git config encoding is unsupported"
        )
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "local Git config encoding is unsupported"
        ) from exc
    if "\r" in text.replace("\r\n", ""):
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "local Git config line endings are unsupported"
        )
    section = ""
    subsection = ""
    entries: list[tuple[str, str, str, str]] = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        stripped = raw_line.strip(" \t")
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if raw_line.endswith("\\"):
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "config continuation is unsupported"
            )
        if stripped.startswith("["):
            section, subsection = _parse_config_section(stripped)
            if section in {"include", "includeif"}:
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "config includes are unsupported"
                )
            continue
        if not section:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "config assignment precedes section"
            )
        key, value = _parse_config_assignment(stripped)
        entries.append((section, subsection, key, value))
    security: dict[str, str] = {}
    for entry_section, entry_subsection, key, value in entries:
        relevant = (
            entry_section == "core"
            and key in {"repositoryformatversion", "bare"}
            or entry_section == "extensions"
            or entry_section == "remote"
            and key in {"promisor", "partialclonefilter"}
        )
        if not relevant:
            continue
        identity = f"{entry_section}.{entry_subsection}.{key}"
        if identity in security:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "duplicate security-relevant config key"
            )
        security[identity] = value
    version = security.get("core..repositoryformatversion")
    bare = _parse_git_bool(security.get("core..bare", ""))
    if version is None or bare is None:
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "required core config keys are missing or invalid"
        )
    if bare:
        raise GitAdmissionError(LOCAL_BARE_UNSUPPORTED, "local repository is bare")
    for identity, value in security.items():
        if identity.startswith("remote."):
            if identity.endswith(".promisor"):
                parsed = _parse_git_bool(value)
                if parsed is None or parsed:
                    raise GitAdmissionError(
                        LOCAL_FORMAT_UNSUPPORTED, "promisor state is unsupported"
                    )
            elif value:
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "partial clone state is unsupported"
                )
    extensions = {
        identity.removeprefix("extensions.."): value.lower()
        for identity, value in security.items()
        if identity.startswith("extensions..")
    }
    if version == "0" and not extensions:
        return "sha1"
    if (
        version == "1"
        and extensions.get("objectformat") == "sha256"
        and set(extensions) <= {"objectformat", "refstorage"}
        and extensions.get("refstorage", "files") == "files"
    ):
        return "sha256"
    raise GitAdmissionError(
        LOCAL_FORMAT_UNSUPPORTED, "repository format or extensions are unsupported"
    )


def _parse_config_section(line: str) -> tuple[str, str]:
    if not line.endswith("]"):
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "malformed config section")
    inside = line[1:-1].strip()
    if " " not in inside and "\t" not in inside:
        if _CONFIG_TOKEN.fullmatch(inside) is None:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "malformed config section"
            )
        return inside.lower(), ""
    match = re.fullmatch(
        r'([A-Za-z][A-Za-z0-9-]*)[ \t]+"((?:[^"\\]|\\[\\"])*)"', inside
    )
    if match is None:
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "malformed config section")
    subsection = match.group(2).replace(r"\"", '"').replace(r"\\", "\\")
    return match.group(1).lower(), subsection.lower()


def _strip_config_comment(value: str) -> str:
    quoted = False
    escaped = False
    for index, character in enumerate(value):
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif (
            not quoted
            and character in "#;"
            and (index == 0 or value[index - 1].isspace())
        ):
            return value[:index]
    return value


def _parse_config_assignment(line: str) -> tuple[str, str]:
    if "=" not in line:
        key = _strip_config_comment(line).strip()
        if _CONFIG_TOKEN.fullmatch(key) is None:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "malformed config assignment"
            )
        return key.lower(), "true"
    key, raw_value = line.split("=", 1)
    key = key.strip()
    if _CONFIG_TOKEN.fullmatch(key) is None:
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "malformed config assignment")
    value = _strip_config_comment(raw_value).strip()
    if value.startswith('"'):
        match = re.fullmatch(r'"((?:[^"\\]|\\[\\"ntb])*)"', value)
        if match is None:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "malformed quoted config value"
            )
        value = (
            match.group(1)
            .replace(r"\n", "\n")
            .replace(r"\t", "\t")
            .replace(r"\b", "\b")
            .replace(r"\"", '"')
            .replace(r"\\", "\\")
        )
    if any(
        ord(character) < 0x20 and character != "\t" or ord(character) == 0x7F
        for character in value
    ):
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "config value contains control bytes"
        )
    return key.lower(), value


def _parse_git_bool(value: str) -> bool | None:
    normalized = value.lower()
    if normalized in {"true", "yes", "on", "1"}:
        return True
    if normalized in {"false", "no", "off", "0"}:
        return False
    return None


def _read_local_head(git_dir: Path, object_format: str) -> tuple[str, list[_FileProof]]:
    data, head_proof = _read_proved_file(git_dir / "HEAD", 512)
    value = _exact_one_line(data)
    proofs = [head_proof]
    if value.startswith("ref: "):
        ref = value.removeprefix("ref: ")
        if not ref.startswith("refs/heads/") or not is_valid_ref_name(
            ref.removeprefix("refs/heads/")
        ):
            raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "HEAD ref is invalid")
        ref_path = git_dir.joinpath(*ref.split("/"))
        try:
            ref_data, ref_proof = _read_proved_file(ref_path, 512)
        except FileNotFoundError:
            packed, packed_proof = _read_packed_refs(git_dir, object_format)
            if ref not in packed:
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "selected HEAD ref is missing"
                )
            value = packed[ref]
            proofs.append(packed_proof)
        else:
            value = _exact_one_line(ref_data)
            proofs.append(ref_proof)
    if not _valid_oid(value, object_format):
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "HEAD object ID is invalid")
    return value, proofs


def _read_packed_refs(
    git_dir: Path, object_format: str
) -> tuple[dict[str, str], _FileProof]:
    data, proof = _read_proved_file(git_dir / "packed-refs", 8 << 20)
    try:
        text = data.decode("utf-8", "strict").replace("\r\n", "\n")
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "packed-refs encoding is invalid"
        ) from exc
    if "\r" in text:
        raise GitAdmissionError(
            LOCAL_FORMAT_UNSUPPORTED, "packed-refs encoding is invalid"
        )
    refs: dict[str, str] = {}
    previous_tag = False
    header_seen = False
    lines = text.removesuffix("\n").split("\n")
    for index, line in enumerate(lines):
        if not line:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "empty packed-refs record"
            )
        if line.startswith("#"):
            if index != 0 or header_seen or not line.startswith("# pack-refs with:"):
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "unsupported packed-refs header"
                )
            header_seen = True
            if any(
                trait not in {"peeled", "fully-peeled", "sorted"}
                for trait in line.removeprefix("# pack-refs with:").split()
            ):
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "unsupported packed-refs trait"
                )
            continue
        if line.startswith("^"):
            if not previous_tag or not _valid_oid(line[1:], object_format):
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "misplaced packed-ref peel"
                )
            previous_tag = False
            continue
        try:
            oid, ref = line.split(" ", 1)
        except ValueError as exc:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "malformed packed ref"
            ) from exc
        if (
            not _valid_oid(oid, object_format)
            or not ref.startswith("refs/")
            or not is_valid_ref_name(ref.removeprefix("refs/"))
        ):
            raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "invalid packed ref")
        if ref.startswith("refs/replace/") or ref in refs:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "replace or duplicate packed ref"
            )
        refs[ref] = oid
        previous_tag = ref.startswith("refs/tags/")
    return refs, proof


def _exact_one_line(data: bytes) -> str:
    data = (
        data.removesuffix(b"\r\n")
        if data.endswith(b"\r\n")
        else data.removesuffix(b"\n")
    )
    if not data or b"\r" in data or b"\n" in data:
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "ref is not exactly one line")
    try:
        return data.decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "ref is not ASCII") from exc


def _read_proved_file(path: Path, maximum: int) -> tuple[bytes, _FileProof]:
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_size > maximum
    ):
        raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "unsafe repository file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (
            opened.st_dev != info.st_dev
            or opened.st_ino != info.st_ino
            or not stat.S_ISREG(opened.st_mode)
        ):
            raise GitAdmissionError(
                LOCAL_LAYOUT_UNSAFE, "repository file changed during open"
            )
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = protocol_json._read_bounded(stream, maximum)
    finally:
        os.close(fd)
    if len(data) > maximum:
        raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "repository file exceeds bound")
    return data, _FileProof(
        path,
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_mtime_ns,
        hashlib.sha256(data).digest(),
    )


def _recheck_proof(proof: _FileProof) -> None:
    try:
        data, current = _read_proved_file(proof.path, proof.size)
    except (OSError, GitAdmissionError) as exc:
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local repository changed during admission"
        ) from exc
    if (
        current.device != proof.device
        or current.inode != proof.inode
        or current.size != proof.size
        or current.mode != proof.mode
        or current.mtime_ns != proof.mtime_ns
        or hashlib.sha256(data).digest() != proof.digest
    ):
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "local repository changed during admission"
        )


def _object_inventory(root: Path) -> tuple[tuple[str, int, int, int, int, int], ...]:
    inventory: list[tuple[str, int, int, int, int, int]] = []
    for directory, directories, files in os.walk(root, followlinks=False):
        root_path = Path(directory)
        names = sorted((*directories, *files), key=os.fsencode)
        for name in names:
            child = root_path / name
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise GitAdmissionError(
                    LOCAL_LAYOUT_UNSAFE, "link in local object inventory"
                )
            inventory.append(
                (
                    child.relative_to(root).as_posix(),
                    info.st_mode,
                    info.st_dev,
                    info.st_ino,
                    info.st_size,
                    info.st_mtime_ns,
                )
            )
    return tuple(inventory)


def _validate_local_administration(git_dir: Path, object_format: str) -> None:
    allowed = {"HEAD", "config", "index", "objects", "refs", "packed-refs"}
    try:
        entries = list(git_dir.iterdir())
    except OSError as exc:
        raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "cannot inventory .git") from exc
    for entry in entries:
        if entry.name not in allowed:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "unexpected local Git administration child"
            )
        if entry.is_symlink():
            raise GitAdmissionError(
                LOCAL_LAYOUT_UNSAFE, "link in local Git administration"
            )
    refs_root = git_dir / "refs"
    if refs_root.exists():
        for root, directories, files in os.walk(refs_root, followlinks=False):
            root_path = Path(root)
            for name in directories:
                if (root_path / name).is_symlink():
                    raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "unsafe ref directory")
            for name in files:
                path = root_path / name
                if path.is_symlink():
                    raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "unsafe ref entry")
                ref = "refs/" + path.relative_to(refs_root).as_posix()
                if ref.startswith("refs/replace/"):
                    raise GitAdmissionError(
                        LOCAL_FORMAT_UNSUPPORTED, "replace refs are unsupported"
                    )
                if not is_valid_ref_name(ref.removeprefix("refs/")):
                    raise GitAdmissionError(
                        LOCAL_FORMAT_UNSUPPORTED, "invalid loose ref name"
                    )
                data, _ = _read_proved_file(path, 512)
                if not _valid_oid(_exact_one_line(data), object_format):
                    raise GitAdmissionError(
                        LOCAL_FORMAT_UNSUPPORTED, "invalid loose ref"
                    )
    forbidden = (
        "info/grafts",
        "shallow",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "objects/info/commit-graph",
        "objects/pack/multi-pack-index",
    )
    if any(git_dir.joinpath(*name.split("/")).exists() for name in forbidden):
        raise GitAdmissionError(LOCAL_FORMAT_UNSUPPORTED, "forbidden local Git state")
    if (git_dir / "packed-refs").exists():
        _read_packed_refs(git_dir, object_format)


def _copy_local_objects(
    source: Path, destination: Path, object_format: str, limits: Limits
) -> list[_FileProof]:
    hash_hex = 40 if object_format == "sha1" else 64
    try:
        entries = list(source.iterdir())
    except OSError as exc:
        raise GitAdmissionError(
            LOCAL_LAYOUT_UNSAFE, "objects directory is unreadable"
        ) from exc
    proofs: list[_FileProof] = []
    pack_files: dict[str, dict[str, Path]] = {}
    admitted_objects = 0
    admitted_bytes = 0
    for entry in entries:
        if entry.is_symlink() or not entry.is_dir():
            raise GitAdmissionError(
                LOCAL_LAYOUT_UNSAFE, "unsafe object inventory entry"
            )
        if entry.name == "info":
            if any(entry.iterdir()):
                raise GitAdmissionError(
                    LOCAL_FORMAT_UNSUPPORTED, "object info sidecars are unsupported"
                )
        elif entry.name == "pack":
            for child in entry.iterdir():
                if child.is_symlink() or not child.is_file():
                    raise GitAdmissionError(LOCAL_LAYOUT_UNSAFE, "unsafe pack entry")
                match = re.fullmatch(
                    rf"(pack-[0-9a-f]{{{hash_hex}}})(\.(?:pack|idx))", child.name
                )
                if match is None:
                    raise GitAdmissionError(
                        LOCAL_FORMAT_UNSUPPORTED, "unsupported pack sidecar"
                    )
                members = pack_files.setdefault(match.group(1), {})
                if match.group(2) in members:
                    raise GitAdmissionError(
                        LOCAL_OBJECT_FORMAT_UNSUPPORTED, "duplicate pack member"
                    )
                members[match.group(2)] = child
        elif re.fullmatch(r"[0-9a-f]{2}", entry.name):
            for child in entry.iterdir():
                if (
                    child.is_symlink()
                    or not child.is_file()
                    or re.fullmatch(rf"[0-9a-f]{{{hash_hex - 2}}}", child.name) is None
                ):
                    raise GitAdmissionError(
                        LOCAL_OBJECT_FORMAT_UNSUPPORTED, "invalid loose object name"
                    )
                destination_path = destination / entry.name / child.name
                size = child.stat(follow_symlinks=False).st_size
                admitted_objects += 1
                admitted_bytes += size
                if (
                    admitted_objects > limits.max_objects
                    or admitted_bytes > limits.max_expanded_bytes
                ):
                    raise GitAdmissionError(
                        INCOMPLETE_SOURCE, "local object inventory exceeds bounds"
                    )
                proof = _copy_proved_file(
                    child, destination_path, limits.max_object_bytes
                )
                proofs.append(proof)
        else:
            raise GitAdmissionError(
                LOCAL_FORMAT_UNSUPPORTED, "unexpected object inventory child"
            )
    for base, members in pack_files.items():
        if set(members) != {".pack", ".idx"}:
            raise GitAdmissionError(
                LOCAL_OBJECT_FORMAT_UNSUPPORTED, "pack/index pair is incomplete"
            )
        pack, pack_proof = _read_proved_file(
            members[".pack"], limits.max_expanded_bytes
        )
        index, index_proof = _read_proved_file(
            members[".idx"], limits.max_expanded_bytes
        )
        _validate_pack_index(base, pack, index, object_format)
        admitted_objects += struct.unpack(">I", pack[8:12])[0]
        admitted_bytes += len(pack) + len(index)
        if (
            admitted_objects > limits.max_objects
            or admitted_bytes > limits.max_expanded_bytes
        ):
            raise GitAdmissionError(
                INCOMPLETE_SOURCE, "local pack inventory exceeds bounds"
            )
        (destination / "pack").mkdir(mode=0o700, exist_ok=True)
        for extension, data in ((".pack", pack), (".idx", index)):
            target = destination / "pack" / f"{base}{extension}"
            target.write_bytes(data)
            target.chmod(0o600)
        proofs.extend((pack_proof, index_proof))
    return proofs


def _copy_proved_file(source: Path, destination: Path, maximum: int) -> _FileProof:
    data, proof = _read_proved_file(source, maximum)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
    finally:
        os.close(fd)
    return proof


def _object_digest(object_format: str, data: bytes) -> bytes:
    return (
        hashlib.sha1(data) if object_format == "sha1" else hashlib.sha256(data)
    ).digest()  # noqa: S324


def _validate_pack_index(
    base: str, pack: bytes, index: bytes, object_format: str
) -> None:
    hash_bytes = 20 if object_format == "sha1" else 32
    if len(pack) < 12 + hash_bytes or pack[:4] != b"PACK":
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "malformed pack header"
        )
    version, count = struct.unpack(">II", pack[4:12])
    if version not in {2, 3}:
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "unsupported pack version"
        )
    trailer = pack[-hash_bytes:]
    if (
        _object_digest(object_format, pack[:-hash_bytes]) != trailer
        or f"pack-{trailer.hex()}" != base
    ):
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "pack checksum or name mismatch"
        )
    fanout_start = 8
    fanout_end = fanout_start + 256 * 4
    if (
        len(index) < fanout_end + 2 * hash_bytes
        or index[:4] != b"\xfftOc"
        or struct.unpack(">I", index[4:8])[0] != 2
    ):
        raise GitAdmissionError(LOCAL_OBJECT_FORMAT_UNSUPPORTED, "unsupported index")
    fanout = struct.unpack(">256I", index[fanout_start:fanout_end])
    if (
        any(right < left for left, right in zip(fanout, fanout[1:]))
        or fanout[-1] != count
    ):
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "pack/index object counts differ"
        )
    object_count = int(count)
    oids_start = fanout_end
    oids_end = oids_start + object_count * hash_bytes
    crc_start = oids_end
    offsets_start = crc_start + object_count * 4
    large_start = offsets_start + object_count * 4
    minimum = large_start + 2 * hash_bytes
    if len(index) < minimum:
        raise GitAdmissionError(LOCAL_OBJECT_FORMAT_UNSUPPORTED, "index is truncated")
    if (
        index[-2 * hash_bytes : -hash_bytes] != trailer
        or _object_digest(object_format, index[:-hash_bytes]) != index[-hash_bytes:]
    ):
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "index checksum mismatch"
        )
    oids = [
        index[oids_start + item * hash_bytes : oids_start + (item + 1) * hash_bytes]
        for item in range(object_count)
    ]
    if any(left >= right for left, right in zip(oids, oids[1:])):
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED,
            "index object IDs are not unique and sorted",
        )
    cumulative = 0
    for bucket, reported in enumerate(fanout):
        while cumulative < len(oids) and oids[cumulative][0] <= bucket:
            cumulative += 1
        if reported != cumulative:
            raise GitAdmissionError(
                LOCAL_OBJECT_FORMAT_UNSUPPORTED,
                "index fanout does not match object IDs",
            )
    large_bytes = len(index) - large_start - 2 * hash_bytes
    if large_bytes < 0 or large_bytes % 8:
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "invalid large-offset table"
        )
    large_count = large_bytes // 8
    used_large: set[int] = set()
    offsets: list[int] = []
    for item in range(object_count):
        raw_offset = struct.unpack(
            ">I", index[offsets_start + item * 4 : offsets_start + (item + 1) * 4]
        )[0]
        if raw_offset & 0x80000000:
            position = raw_offset & 0x7FFFFFFF
            if position >= large_count or position in used_large:
                raise GitAdmissionError(
                    LOCAL_OBJECT_FORMAT_UNSUPPORTED, "invalid large-offset reference"
                )
            used_large.add(position)
            offset = struct.unpack(
                ">Q",
                index[large_start + position * 8 : large_start + (position + 1) * 8],
            )[0]
        else:
            offset = raw_offset
        if offset < 12 or offset >= len(pack) - hash_bytes or offset in offsets:
            raise GitAdmissionError(
                LOCAL_OBJECT_FORMAT_UNSUPPORTED, "invalid or duplicate pack offset"
            )
        offsets.append(offset)
    if used_large != set(range(large_count)):
        raise GitAdmissionError(
            LOCAL_OBJECT_FORMAT_UNSUPPORTED, "unreferenced large offset"
        )
    crc_values = (
        struct.unpack(f">{object_count}I", index[crc_start:offsets_start])
        if object_count
        else ()
    )
    ordered = sorted(zip(offsets, crc_values))
    for position, (offset, expected_crc) in enumerate(ordered):
        end = (
            ordered[position + 1][0]
            if position + 1 < len(ordered)
            else len(pack) - hash_bytes
        )
        if end <= offset or zlib.crc32(pack[offset:end]) & 0xFFFFFFFF != expected_crc:
            raise GitAdmissionError(
                LOCAL_OBJECT_FORMAT_UNSUPPORTED, "pack entry CRC mismatch"
            )


def _seal_object_store(root: Path) -> None:
    paths: list[Path] = []
    for directory, directories, files in os.walk(root, followlinks=False):
        root_path = Path(directory)
        paths.append(root_path)
        for name in directories:
            child = root_path / name
            if child.is_symlink():
                raise GitAdmissionError(
                    LOCAL_LAYOUT_UNSAFE, "private object store contains a link"
                )
        for name in files:
            child = root_path / name
            if child.is_symlink() or not child.is_file():
                raise GitAdmissionError(
                    LOCAL_LAYOUT_UNSAFE, "private object store contains a special file"
                )
            child.chmod(0o400)
    for sealed_directory in sorted(
        paths, key=lambda value: len(value.parts), reverse=True
    ):
        sealed_directory.chmod(0o500)
