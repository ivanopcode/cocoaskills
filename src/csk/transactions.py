from __future__ import annotations

from . import protocol_json

import base64
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import sys
import threading
import time
import unicodedata
import uuid
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Any, Literal, NamedTuple, Protocol, cast

from csk.locking import canonical_manager_home_identity, canonical_project_identity

ABSENT_DIGEST = "absent"
JOURNAL_SCHEMA = "csk-install-transaction-v1"
_TRANSACTION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# Bounded wait for an in-flight publication before a lock-free check advises recovery.
RECOVERY_CHECK_SETTLE_SECONDS = 1.0
_DIGEST_DOMAIN = b"csk-transaction-target-v1\0"
_ENTRY_CONTENT_DOMAIN = b"csk-transaction-entry-content-v1\0"
_STAGING_PREFIX_DOMAIN = b"csk-transaction-staging-prefix-v1\0"
_STAGING_COPY_CHUNK_SIZE = 32 * 1024
_MOVEFILE_REPLACE_EXISTING = 0x00000001
_MOVEFILE_WRITE_THROUGH = 0x00000008
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_HANDLE = 6
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183

Phase = Literal["preparing", "prepared", "committing", "cleanup", "rolling_back"]
CommitState = Literal["pending", "backed_up", "committed", "rolled_back"]
CleanupRole = Literal["staged", "backup", "rollback"]
CleanupState = Literal["pending", "tombed", "removed"]
TargetKind = Literal["bytes", "entry"]
CleanupEntryKind = Literal["file", "directory", "link"]
StagingEntryKind = Literal["file", "directory", "link"]
FaultHook = Callable[[str, "JournalTarget | None"], None]
PreWriteHook = Callable[["JournalTarget"], None]


class TransactionError(Exception):
    pass


class TransactionStateChangedError(TransactionError):
    """The journal directory changed while its names were being read."""


class TransactionCorruptionError(TransactionError):
    pass


class TransactionIncompleteError(TransactionError):
    """A journal remains: committed cleanup, partial rollback or paused replay."""

    def __init__(self, code: str, phase: str, detail: str) -> None:
        self.code = code
        self.phase = phase
        super().__init__(f"{code}: {detail}")


class HomeLockWitness(Protocol):
    @property
    def home_identity(self) -> str: ...

    def assert_held(self) -> None: ...


@dataclass(frozen=True)
class MutableTarget:
    target_class: str
    identifier: str
    live_path: Path
    desired_path: Path | None
    expected_preimage_digest: str | None = None
    expected_generation: str | None = None
    generation_path: str | None = None
    kind: TargetKind = "bytes"
    # Opaque publication-time recheck payload, interpreted by the engine's
    # pre-write hook. The engine only validates that it is a JSON-safe dict
    # carrying a string "kind" and round-trips it through the journal, so a
    # crashed commit replays with the same recheck on recovery.
    # An optional "commit_guard" member additionally requires a journal-wide
    # pre-commit hook before any forward target, including on crash replay.
    publication_recheck: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class TransactionPlan:
    transaction_id: str
    project_identity: str
    targets: tuple[MutableTarget, ...]
    generation_digests: Mapping[str, str] | None = None


@dataclass(frozen=True)
class StagingTreeEntry:
    relative_path: str
    kind: StagingEntryKind
    mode: int
    size: int
    digest: str | None
    link_target: str | None = None
    link_is_directory: bool | None = None


@dataclass
class JournalTarget:
    target_class: str
    identifier: str
    kind: TargetKind
    live_path: str
    staged_path: str | None
    staged_source: str | None
    staging_entries: list[StagingTreeEntry]
    backup_path: str
    rollback_path: str
    expected_preimage_digest: str | None
    expected_generation: str | None
    generation_path: str | None
    desired_digest: str
    staging_index: int = 0
    staging_active: bool = False
    staging_created: bool = False
    staging_bytes: int = 0
    staging_prefix_digest: str | None = None
    staging_write_bytes: int = 0
    staging_write_digest: str | None = None
    staging_finalize_index: int = 0
    staging_finalize_active: bool = False
    backup_digest: str | None = None
    state: CommitState = "pending"
    publication_recheck: dict[str, Any] | None = None


@dataclass(frozen=True)
class CleanupTreeEntry:
    relative_path: str
    kind: CleanupEntryKind
    mode: int
    digest: str | None
    link_target: str | None = None


@dataclass
class JournalCleanupSidecar:
    target_index: int
    role: CleanupRole
    path: str
    tomb_path: str
    expected_digest: str
    entries: list[CleanupTreeEntry]
    state: CleanupState
    writable_index: int = 0
    writable_active: bool = False


@dataclass(frozen=True)
class RenameThawRecord:
    target_index: int
    source_path: str
    destination_path: str
    original_mode: int
    thawed_mode: int
    expected_digest: str


_ACTIVE_RENAME_THAW: ContextVar[tuple[JournalTarget, RenameThawRecord] | None] = (
    ContextVar("_ACTIVE_RENAME_THAW", default=None)
)


_PREPARING_CLEANUP: ContextVar[JournalTarget | None] = ContextVar("_PREPARING_CLEANUP", default=None)


def is_preparing_cleanup(target: JournalTarget) -> bool:
    """This witness is transient and cannot be supplied by an on-disk journal."""
    return _PREPARING_CLEANUP.get() is target


@dataclass
class Journal:
    schema: str
    transaction_id: str
    project_identity: str
    phase: Phase
    ordered_target_classes: list[str]
    generation_digests: dict[str, str]
    targets: list[JournalTarget]
    cleanup_sidecars: list[JournalCleanupSidecar]
    pending_rename_thaw: RenameThawRecord | None = None
    # Recorded worktree and Git common directory paths that an operator
    # rollback gave up. Their files are never inspected, deleted or adopted
    # again, even when the checkout returns. Omitted from the record when empty.
    detached_roots: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RollbackOutcome:
    """Result of an explicit operator rollback.

    ``committed`` means the journal had already committed, so the command
    finished its cleanup instead of undoing it. ``missing_projects`` lists the
    recorded (worktree, Git common directory) pairs whose part of the journal
    was relinquished without inspecting or changing them.
    """

    committed: bool
    missing_projects: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class InstallMarkerGenerationGroup:
    """Every marker-bearing generation for one journaled context target."""

    transaction_id: str
    target_identifier: str
    paths: tuple[Path, ...]


class TransactionEngine:
    """Durable generic replacement transactions under a caller-held home lock."""

    def __init__(
        self,
        csk_home: Path,
        *,
        fault_hook: FaultHook | None = None,
        pre_write_hook: PreWriteHook | None = None,
        pre_commit_hook: Callable[[Journal], None] | None = None,
    ):
        self.home = csk_home.expanduser().resolve(strict=False)
        self.journal_root = self.home / "state" / "transactions" / "v1"
        self._fault_hook = fault_hook
        self._pre_write_hook = pre_write_hook
        self._pre_commit_hook = pre_commit_hook
        self._mutex = threading.Lock()
        self._active_witness: HomeLockWitness | None = None
        self._active_home_identity: str | None = None
        self._vanished_roots: tuple[Path, ...] = ()
        self._vanished_projects: tuple[tuple[Path, Path], ...] = ()
        self._detached_roots: tuple[Path, ...] = ()
        self._operator_rollback = False

    def prepare(self, lock: HomeLockWitness, plan: TransactionPlan) -> Journal:
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            journal, sources = self._build_journal(plan)
            path = self._journal_path(journal.transaction_id)
            if path.exists():
                raise TransactionError(
                    f"transaction already exists: {journal.transaction_id}"
                )
            self._save_journal(journal, create=True)
            try:
                for target_index, (target, source) in enumerate(
                    zip(journal.targets, sources, strict=True)
                ):
                    if source is None:
                        continue
                    assert target.staged_path is not None
                    self._stage_target(journal, target_index, source)
                    if (
                        _target_digest(target, Path(target.staged_path))
                        != target.desired_digest
                    ):
                        raise TransactionCorruptionError(
                            f"staged target changed while preparing: {target.target_class}/{target.identifier}"
                        )
                for target in journal.targets:
                    target.staged_source = None
                    target.staging_entries = []
                    target.staging_index = 0
                    target.staging_finalize_index = 0
                    target.staging_finalize_active = False
                    self._clear_staging_progress(target)
                journal.phase = "prepared"
                self._save_journal(journal)
                self._emit("prepared", None)
                return _clone_journal(journal)
            except Exception:
                self._discard_prepared(journal)
                raise

    def _stage_target(
        self,
        journal: Journal,
        target_index: int,
        source: Path,
    ) -> None:
        target = journal.targets[target_index]
        if target.staged_path is None or target.staged_source != str(source):
            raise TransactionCorruptionError(
                f"staging source is inconsistent: {target.target_class}/{target.identifier}"
            )
        staged = Path(target.staged_path)
        while target.staging_index < len(target.staging_entries):
            entry = target.staging_entries[target.staging_index]
            target.staging_active = True
            target.staging_created = False
            target.staging_bytes = 0
            target.staging_prefix_digest = None
            target.staging_write_bytes = 0
            target.staging_write_digest = None
            self._save_journal(journal)
            self._emit("before_staging_entry_create", target)
            self._create_staging_entry(source, staged, entry)
            target.staging_created = True
            self._save_journal(journal)
            self._emit("staging_entry_created", target)
            if entry.kind == "file":
                self._copy_staging_file(journal, target, source, staged, entry)
            destination = _staging_entry_path(staged, entry.relative_path)
            _validate_staging_entry_modes(
                destination,
                entry,
                {_staging_construction_mode(entry)},
            )
            target.staging_index += 1
            self._clear_staging_progress(target)
            self._save_journal(journal)
            self._emit("staging_entry_completed", target)
        self._finalize_staging_modes(journal, target)

    def _finalize_staging_modes(
        self,
        journal: Journal,
        target: JournalTarget,
    ) -> None:
        if target.staged_path is None:
            raise TransactionCorruptionError(
                f"staging path is missing: {target.target_class}/{target.identifier}"
            )
        staged = Path(target.staged_path)
        order = [
            entry for entry in reversed(target.staging_entries) if entry.kind != "link"
        ]
        while target.staging_finalize_index < len(order):
            entry = order[target.staging_finalize_index]
            destination = _staging_entry_path(staged, entry.relative_path)
            target.staging_finalize_active = True
            self._save_journal(journal)
            self._emit("before_staging_mode_finalize", target)
            _validate_staging_entry_modes(
                destination,
                entry,
                {_staging_construction_mode(entry), entry.mode},
            )
            _set_entry_mode_durably(destination, entry, entry.mode)
            _validate_staging_entry(destination, entry)
            self._emit("staging_mode_finalized", target)
            target.staging_finalize_index += 1
            target.staging_finalize_active = False
            self._save_journal(journal)
            self._emit("staging_mode_finalize_completed", target)

    def _create_staging_entry(
        self,
        source_root: Path,
        staged_root: Path,
        entry: StagingTreeEntry,
    ) -> None:
        self._assert_mutation_witness()
        source = _staging_entry_path(source_root, entry.relative_path)
        destination = _staging_entry_path(staged_root, entry.relative_path)
        _validate_staging_entry(source, entry)
        if _path_exists(destination):
            raise TransactionCorruptionError(
                f"staging entry exists before creation: {destination}"
            )
        _require_safe_staging_parent(destination.parent)
        if entry.kind == "link":
            if entry.link_target is None:
                raise TransactionCorruptionError(
                    f"staging link has no recorded destination: {destination}"
                )
            destination.symlink_to(
                entry.link_target,
                target_is_directory=bool(entry.link_is_directory),
            )
        elif entry.kind == "directory":
            construction_mode = _staging_construction_mode(entry)
            destination.mkdir(mode=construction_mode)
            destination.chmod(construction_mode)
            _sync_directory(destination)
        else:
            fd = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            try:
                destination.chmod(_staging_construction_mode(entry))
                os.fsync(fd)
            finally:
                os.close(fd)
        _sync_directory(destination.parent)
        self._assert_mutation_witness()

    def _copy_staging_file(
        self,
        journal: Journal,
        target: JournalTarget,
        source_root: Path,
        staged_root: Path,
        entry: StagingTreeEntry,
    ) -> None:
        self._assert_mutation_witness()
        source = _staging_entry_path(source_root, entry.relative_path)
        destination = _staging_entry_path(staged_root, entry.relative_path)
        _validate_staging_entry(source, entry)
        prefix = hashlib.sha256(_STAGING_PREFIX_DOMAIN)
        with (
            source.open("rb") as source_handle,
            destination.open("ab", buffering=0) as destination_handle,
        ):
            while True:
                chunk = source_handle.read(_STAGING_COPY_CHUNK_SIZE)
                if not chunk:
                    break
                prefix.update(chunk)
                target.staging_write_bytes = target.staging_bytes + len(chunk)
                target.staging_write_digest = "sha256:" + prefix.hexdigest()
                self._save_journal(journal)
                self._assert_mutation_witness()
                view = memoryview(chunk)
                while view:
                    written = destination_handle.write(view)
                    if written is None or written <= 0:
                        raise OSError("short staging write")
                    view = view[written:]
                os.fsync(destination_handle.fileno())
                self._assert_mutation_witness()
                self._emit("after_staging_chunk_sync", target)
                target.staging_bytes = target.staging_write_bytes
                target.staging_prefix_digest = target.staging_write_digest
                target.staging_write_bytes = 0
                target.staging_write_digest = None
                self._save_journal(journal)
                self._emit("during_staging_copy", target)
        _validate_staging_entry(source, entry)

    @staticmethod
    def _clear_staging_progress(target: JournalTarget) -> None:
        target.staging_active = False
        target.staging_created = False
        target.staging_bytes = 0
        target.staging_prefix_digest = None
        target.staging_write_bytes = 0
        target.staging_write_digest = None

    def commit(self, lock: HomeLockWitness, transaction_id: str) -> None:
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            journal = self._load_journal(transaction_id)
            self._resume(journal)

    def require_recovered(self, lock: HomeLockWitness) -> None:
        """Refuse read-before-recovery callers without changing journal state."""
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            # The caller holds the home lock, so no other publication can be in flight.
            self._refuse_pending(settle_seconds=0.0)

    def first_pending_transaction(self) -> str | None:
        """Inspect journal names without taking a lock or authorizing recovery."""
        pending = self._journal_ids()
        return pending[0] if pending else None

    def pending_transaction_ids(self) -> list[str]:
        """Return all pending transaction IDs without creating files or taking locks."""
        return list(self._journal_ids())

    def check_recovery_for_plan(self) -> None:
        """Inspect journal names without creating locks or authorizing any mutation.

        This check runs without the home lock, so the journal it sees may belong
        to a publication that another process is committing under that lock right
        now. Such a journal disappears within moments, while an abandoned one
        stays. The check therefore looks again for up to
        ``RECOVERY_CHECK_SETTLE_SECONDS`` before it reports an unfinished
        publication and advises recovery.
        """
        self._refuse_pending(settle_seconds=RECOVERY_CHECK_SETTLE_SECONDS)

    def _refuse_pending(self, *, settle_seconds: float) -> None:
        """Refuse while a journal stays pending for ``settle_seconds``."""
        deadline = time.monotonic() + settle_seconds
        while True:
            try:
                pending = self.first_pending_transaction()
            except TransactionStateChangedError:
                # A publication finished or began while the names were read.
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
                continue
            if not pending or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        if pending:
            raise TransactionError(
                "transaction_recovery_required: unfinished publication; "
                "finish recovery with csk install or, to abandon an uncommitted "
                f"publication, run csk recover --rollback {pending}; then retry"
            )

    def recover(self, lock: HomeLockWitness) -> None:
        """Recover every home journal, regardless of the initiating project."""
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            failures: list[TransactionError] = []
            records: list[tuple[Journal, bool]] = []
            for transaction_id in self._journal_ids(failures=failures):
                try:
                    records.append(self._load_journal_record(transaction_id))
                except TransactionError as exc:
                    failures.append(exc)
            if failures:
                # A malformed record may name any destination. Establish the
                # full set of write claims before recovering even the first ID.
                failures.extend(TransactionError(
                    f"Retained journal {journal.transaction_id}: an unreadable journal has unknown targets"
                ) for journal, _ in records)
                self._raise_recovery_failures(failures)
            blocked_paths: list[tuple[str, ...]] = []
            for journal, deleting in records:
                transaction_id = journal.transaction_id
                if len(records) > 1:
                    # A later record must still be the one that owned the paths
                    # inventoried before an earlier journal was replayed.
                    try:
                        current, current_deleting = self._load_journal_record(transaction_id)
                        if current != journal or current_deleting != deleting:
                            raise TransactionCorruptionError(f"Journal changed during recovery: {transaction_id}")
                    except TransactionError as exc:
                        failures.append(exc)
                        break
                try:
                    if blocked_paths and any(
                        path[:len(blocked)] == blocked or blocked[:len(path)] == path
                        for path in self._recovery_target_paths(journal) for blocked in blocked_paths
                    ):
                        raise TransactionError("A previous unresolved journal owns an overlapping target")
                    with self._recovery_scope(journal):
                        if deleting:
                            # A removal tomb exists only after every recorded
                            # sidecar was removed, or relinquished by an operator
                            # rollback. Finishing it discards no project state.
                            self._finish_journal_removal(journal)
                        elif journal.detached_roots:
                            # An operator rollback already gave the project up;
                            # only the same operator command may finish it.
                            raise self._interrupted_rollback_error(journal)
                        elif self._vanished_projects:
                            # A missing path never proves deletion: the project may
                            # be moved, renamed or on an unmounted volume. Only
                            # csk recover --rollback, after the operator confirms
                            # the deletion, may relinquish the project's part.
                            raise self._missing_project_error(journal)
                        elif journal.phase in {"prepared", "committing"} and (
                            "workspace-binding-grant" in journal.ordered_target_classes
                            or any(
                                t.publication_recheck is not None
                                and t.publication_recheck.get("ignore_mode_switch") is True
                                for t in journal.targets
                            )
                        ):
                            # Restore coupled files after a mode switch. A grant
                            # requires the operator to retry the original binding.
                            self._rollback(journal)
                        else:
                            self._resume_locked(journal)
                    continue
                except TransactionIncompleteError as exc:
                    failures.append(exc)
                except Exception as exc:
                    failure = self._incomplete_error(journal, exc, operation=f"recover transaction {transaction_id}")
                    failure.__cause__ = exc
                    failures.append(failure)
                blocked_paths.extend(self._recovery_target_paths(journal))
            self._raise_recovery_failures(failures)

    @staticmethod
    def _raise_recovery_failures(failures: list[TransactionError]) -> None:
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise TransactionError("Unresolved recovery journals:\n" + "\n".join(map(str, failures)))

    @staticmethod
    def _recovery_target_paths(journal: Journal) -> Iterator[tuple[str, ...]]:
        for target in journal.targets:
            # Overlap is conservative across case-folding filesystems. Keep
            # the journal's lexical path when a moved boundary cannot resolve.
            for raw in (target.live_path, target.staged_path, target.backup_path, target.rollback_path):
                if raw is not None:
                    path = Path(raw)
                    yield tuple(_normalize_namespace_component(part) for part in path.parts)

    def rollback(self, lock: HomeLockWitness, transaction_id: str) -> RollbackOutcome:
        """Explicitly abandon one unfinished publication, retaining boundary checks.

        Forward approval is unnecessary for restoring recorded preimages. A
        committed transaction must finish cleanup instead of being undone.
        This operator command is the only path that relinquishes the part of a
        journal whose recorded project is missing; automatic recovery keeps it.
        A committed journal of a missing project finishes its cleanup here,
        because ordinary recovery keeps such a journal.
        """
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            journal, deleting = self._load_journal_record(transaction_id)
            committed = journal.phase == "cleanup" and not deleting
            if committed and not journal.detached_roots:
                try:
                    missing = self._missing_projects(journal)
                except TransactionError:
                    missing = ()
                if not missing:
                    raise TransactionError("installation already committed; rerun csk install to finish cleanup")
            self._operator_rollback = True
            try:
                with self._recovery_scope(journal):
                    relinquished = () if deleting else self._relinquished_pairs(journal)
                    if deleting:
                        self._finish_journal_removal(journal)
                    elif journal.phase == "preparing":
                        self._discard_prepared(journal)
                    elif committed:
                        self._resume_locked(journal)
                    else:
                        self._rollback(journal)
            except Exception as exc:
                raise self._incomplete_error(journal, exc) from exc
            finally:
                self._operator_rollback = False
            return RollbackOutcome(committed=committed, missing_projects=relinquished)

    def _relinquished_pairs(self, journal: Journal) -> tuple[tuple[str, str], ...]:
        pairs: list[tuple[str, str]] = []
        roots = {str(root) for root in self._vanished_roots}
        for target in journal.targets:
            payload = target.publication_recheck
            if not payload or payload.get("kind") not in {"git-common-exclude", "git-common-exclude-block"}:
                continue
            pair = (str(payload.get("project")), str(payload.get("root")))
            if (pair[0] in roots or pair[1] in roots) and pair not in pairs:
                pairs.append(pair)
        return tuple(pairs)

    def _interrupted_rollback_error(self, journal: Journal) -> TransactionIncompleteError:
        """Describe a journal whose operator rollback stopped after giving the project up."""
        transaction_id = journal.transaction_id
        action = "finish its cleanup" if journal.phase == "cleanup" else "finish the rollback"
        return TransactionIncompleteError("transaction_rollback_deferred", journal.phase, "\n".join([
            f"An operator rollback of journal {transaction_id} stopped after it gave up the recorded project.",
            f"Recovery journal={self._journal_path(transaction_id)}; phase={journal.phase}",
            *(f"  Given up: {root}" for root in journal.detached_roots),
            "Recovery changed nothing. csk never inspects, deletes or adopts files below a given-up path, "
            "even when the project is present again.",
            f"Remedy: rerun csk recover --rollback {transaction_id} to {action}.",
        ]))
    def _missing_project_error(self, journal: Journal) -> TransactionIncompleteError:
        """Describe a journal kept because its recorded project path is missing."""
        transaction_id = journal.transaction_id
        if journal.phase == "cleanup":
            effect = ("the installation already committed, so this finishes cleanup outside the project "
                      "and discards the project's part of the journal")
        elif journal.phase == "preparing":
            effect = "this discards the unfinished preparation"
        else:
            effect = ("this restores the recorded preimages outside the project "
                      "and discards the project's part of the journal")
        return TransactionIncompleteError("transaction_project_missing", journal.phase, "\n".join([
            f"Recovery kept journal {transaction_id} because its recorded project is missing.",
            f"Recovery journal={self._journal_path(transaction_id)}; phase={journal.phase}",
            *(f"  Recorded project: {worktree}; Git common directory: {root}"
              for worktree, root in self._vanished_projects),
            *self._target_rows(journal),
            "A missing path does not prove deletion: the project may have been moved or renamed, "
            "or its volume may be unmounted. Recovery changed nothing; the journal and its backups are kept.",
            "Remedy: if the project was moved or renamed, or its volume is unmounted, restore or remount it "
            "at the recorded path, then rerun csk install to finish recovery. Only after confirming that "
            f"the project was deleted, run csk recover --rollback {transaction_id}; {effect}.",
        ]))

    def pending_failure(
        self, lock: HomeLockWitness, transaction_id: str, cause: Exception,
    ) -> TransactionIncompleteError | None:
        """Describe a retained journal after an install exception, under its lock."""
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            if transaction_id not in self._journal_ids():
                return None
            journal, _deleting = self._load_journal_record(transaction_id)
            return self._incomplete_error(journal, cause)

    def _incomplete_error(
        self, journal: Journal, cause: Exception, *, operation: str | None = None,
    ) -> TransactionIncompleteError:
        def cause_text(error: BaseException) -> str:
            if isinstance(error, BaseExceptionGroup):
                return "; ".join(cause_text(item) for item in error.exceptions)
            return str(error)

        if journal.phase == "cleanup":
            code = "transaction_cleanup_deferred"
            summary = "Installation committed; cleanup is incomplete."
        elif journal.phase == "rolling_back":
            code = "transaction_rollback_deferred"
            summary = "Installation rollback is incomplete; partial state is retained."
        elif journal.phase == "preparing":
            code = "transaction_preparation_cleanup_deferred"
            summary = "Preparation stopped; staged state still requires cleanup."
        else:
            match = re.search(r"\bmcp_[a-z_]+", str(cause))
            candidate = getattr(cause, "code", None)
            code = candidate if isinstance(candidate, str) else (match.group() if match else "transaction_recovery_required")
            summary = "Publication paused; interrupted state is retained."
        rows = self._target_rows(journal)
        path = self._journal_path(journal.transaction_id)
        tomb = self._journal_tomb_path(journal.transaction_id)
        if _path_exists(tomb):
            path = tomb
        remedy = (
            f"Remedy: to abandon this unfinished publication, run csk recover --rollback {journal.transaction_id}, "
            "then rerun csk install to review a fresh plan. Keep the journal and its sidecars until rollback succeeds."
            if code == "mcp_recovery_observation_missing" else
            "Remedy: restore the recorded trusted launcher and publication boundaries, "
            "then rerun csk install to recover. Keep the journal and its sidecars."
        )
        for target in journal.targets:
            payload = target.publication_recheck
            if payload and payload.get("kind") in {"git-common-exclude", "git-common-exclude-block"}:
                remedy += (
                    f" Restore or remount the original worktree at {payload.get('project')} "
                    f"and its original Git common directory at {payload.get('root')} "
                    "if the paths were moved or are inaccessible. Preserve the journal and sidecars."
                )
                break
        return TransactionIncompleteError(code, journal.phase, "\n".join([
            summary, f"Recovery journal={path}; phase={journal.phase}", *rows,
            f"Cause: {operation + ': ' if operation else ''}{cause_text(cause)}",
            remedy,
        ]))

    def _target_rows(self, journal: Journal) -> list[str]:
        rows = []
        for target in journal.targets:
            if any(Path(target.live_path).parent.is_relative_to(root) for root in self._vanished_roots):
                # Never inspect a missing project; name where its preimage was kept.
                kept = (f"; preimage backup={target.backup_path}"
                        if target.state in {"backed_up", "committed"} and target.backup_digest != ABSENT_DIGEST
                        else "")
                rows.append(f"  {target.target_class}/{target.identifier} {target.live_path}: "
                            f"journal={target.state}; live=missing (recorded project is absent){kept}")
                continue
            try:
                # Boundary verification precedes inspection; never follow a
                # moved ancestor merely to enrich an error report.
                self._run_pre_write_hook(target)
                digest = _target_digest(target, Path(target.live_path))
                if digest == target.desired_digest:
                    observed = "desired"
                elif digest == target.expected_preimage_digest or digest == target.backup_digest:
                    observed = "preimage"
                elif digest == ABSENT_DIGEST:
                    observed = "absent"
                else:
                    observed = f"changed ({digest})"
            except Exception:
                observed = "unverified (publication boundary unavailable)"
            rows.append(f"  {target.target_class}/{target.identifier} {target.live_path}: "
                        f"journal={target.state}; live={observed}")
        return rows

    def referenced_generation_digests(self, lock: HomeLockWitness) -> dict[str, str]:
        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            result: dict[str, str] = {}
            for transaction_id in self._journal_ids():
                journal, deleting = self._load_journal_record(transaction_id)
                if deleting:
                    continue
                for key, digest in journal.generation_digests.items():
                    previous = result.setdefault(key, digest)
                    if previous != digest:
                        raise TransactionCorruptionError(
                            f"generation {key!r} has conflicting journal digests"
                        )
            return dict(sorted(result.items(), key=lambda item: _utf8_key(item[0])))

    def referenced_install_marker_groups(
        self,
        lock: HomeLockWitness,
    ) -> tuple[InstallMarkerGenerationGroup, ...]:
        """Return context generations grouped by their journaled target.

        GC must prove that every relevant target still has at least one valid
        marker generation.  Keeping the paths grouped prevents a disappeared
        target from being hidden by an unrelated target's valid sidecar.  A
        malformed journal raises instead of returning a partial result.
        """

        lock.assert_held()
        with self._mutex, self._witness_scope(lock):
            groups: list[InstallMarkerGenerationGroup] = []
            for transaction_id in self._journal_ids():
                journal, _deleting = self._load_journal_record(
                    transaction_id
                )
                for target_index, target in enumerate(journal.targets):
                    if not (
                        target.target_class == "10-context"
                        or target.identifier.startswith("context/")
                    ):
                        continue
                    paths: set[Path] = set()
                    values = (
                        target.live_path,
                        target.staged_path,
                        target.staged_source,
                        target.backup_path,
                        target.rollback_path,
                    )
                    for value in values:
                        if value is not None:
                            paths.add(Path(value))
                    for cleanup in journal.cleanup_sidecars:
                        if cleanup.target_index == target_index:
                            paths.add(Path(cleanup.path))
                            paths.add(Path(cleanup.tomb_path))
                    groups.append(
                        InstallMarkerGenerationGroup(
                            transaction_id=transaction_id,
                            target_identifier=target.identifier,
                            paths=tuple(
                                sorted(
                                    paths,
                                    key=lambda item: _utf8_key(str(item)),
                                )
                            ),
                        )
                    )
            return tuple(groups)

    @contextmanager
    def _recovery_scope(self, journal: Journal) -> Iterator[None]:
        """Recognize whole missing namespaces only while recovering a validated record."""
        projects = self._missing_projects(journal)
        detached = tuple(Path(root) for root in journal.detached_roots)
        self._vanished_projects = projects
        self._detached_roots = detached
        self._vanished_roots = tuple(dict.fromkeys([*(root for pair in projects for root in pair), *detached]))
        try:
            with self._shared_exclude_locks(journal):
                yield
        finally:
            self._vanished_roots = ()
            self._vanished_projects = ()
            self._detached_roots = ()

    @staticmethod
    def _missing_projects(journal: Journal) -> tuple[tuple[Path, Path], ...]:
        """Return recorded (worktree, Git common directory) pairs that are both missing.

        Missing only means nothing exists at the recorded paths. It does not
        prove deletion: a moved, renamed or unmounted project looks the same.
        Callers decide whether an operator confirmed the deletion.
        """
        projects: list[tuple[Path, Path]] = []
        for target in journal.targets:
            payload = target.publication_recheck
            if not payload or payload.get("kind") not in {"git-common-exclude", "git-common-exclude-block"}:
                continue
            project, common = payload.get("project"), payload.get("root")
            if not isinstance(project, str) or not isinstance(common, str):
                continue
            root = Path(common)
            worktree = Path(project)
            if (root.is_absolute() and Path(target.live_path) == root / "info" / "exclude"
                    and _directory_provably_absent(worktree) and _directory_provably_absent(root)
                    and canonical_project_identity(worktree) == journal.project_identity):
                from .sources.boundaries import _identity_from_json
                for field in ("root_identity", "ancestors"):
                    identities = payload.get(field)
                    if (not isinstance(identities, list) or len(identities) != 1
                            or _identity_from_json(identities[0], subject=field) is None):
                        raise TransactionCorruptionError(f"Invalid Git exclude journal {field}")
                if (target.target_class != "mcp-gitignore" or target.kind != "bytes"
                        or payload.get("expected_live") != target.expected_preimage_digest):
                    raise TransactionCorruptionError("Invalid Git exclude target for missing project")
                _shared_key(target)
                if (worktree, root) not in projects:
                    projects.append((worktree, root))
        return tuple(projects)

    def _target_vanished(self, target: JournalTarget) -> bool:
        # Sidecars and their tombs are validated siblings of the live target.
        # Recheck both roots before relinquishing any of their recorded state.
        parent = Path(target.live_path).parent
        if any(parent.is_relative_to(root) for root in self._detached_roots):
            # Already given up: never inspect it again, even if it returned.
            return True
        if not self._vanished_roots or not any(
            parent.is_relative_to(root) for root in self._vanished_roots
        ):
            return False
        self._check_vanished_roots()
        return True

    def _check_vanished_roots(self) -> None:
        if any(not _directory_provably_absent(root)
               for root in self._vanished_roots if root not in self._detached_roots):
            raise TransactionCorruptionError("Recorded worktree or Git common directory reappeared during recovery")

    def _detach_vanished(self, journal: Journal) -> None:
        """Record, with the save that gives a missing project up, that it is given up.

        Only the operator rollback may do this. After that save the roots are
        final: re-entry never runs their hooks or reappearance checks and
        never deletes or adopts their files.
        """
        if not self._operator_rollback:
            raise TransactionCorruptionError("automatic recovery cannot give up a missing project")
        roots = sorted({*journal.detached_roots, *(str(root) for root in self._vanished_roots)}, key=_utf8_key)
        if roots != journal.detached_roots:
            journal.detached_roots = roots
            self._detached_roots = tuple(Path(root) for root in roots)

    @contextmanager
    def _shared_exclude_locks(self, journal: Journal) -> Iterator[None]:
        # All publication paths, including explicit rollback and cleanup,
        # acquire the same validated locks after the home lock, in stable order.
        self._assert_mutation_witness()
        if journal.phase == "preparing":
            # No live target has been swapped. Cleanup authenticates the
            # private staged entries even if the original Git project is gone.
            yield
            return
        from . import gitignore_gate
        with ExitStack() as stack:
            for path in sorted({
                t.live_path for t in journal.targets
                if t.publication_recheck is not None
                and t.publication_recheck.get("kind") in {"git-common-exclude", "git-common-exclude-block"}
                and not self._target_vanished(t)
            }):
                # A journal cannot grant authority to create a lock beside an
                # arbitrary path. Resolve its project through real Git first.
                for target in journal.targets:
                    if target.live_path == path and target.publication_recheck is not None:
                        project = target.publication_recheck.get("project")
                        if not isinstance(project, str) or gitignore_gate.ignore_path(Path(project), "exclude") != Path(path):
                            raise TransactionCorruptionError("Shared exclude journal destination changed")
                stack.enter_context(gitignore_gate.exclude_file_lock(Path(path)))
            yield

    def _resume(self, journal: Journal) -> None:
        with self._shared_exclude_locks(journal):
            self._resume_locked(journal)

    def _resume_locked(self, journal: Journal) -> None:
        self._resolve_pending_rename_thaw(journal)
        if journal.phase == "preparing":
            self._discard_prepared(journal)
        elif journal.phase in {"prepared", "committing"}:
            self._commit_journal(journal)
        elif journal.phase == "cleanup":
            self._cleanup_committed(journal)
        elif journal.phase == "rolling_back":
            self._rollback(journal)
        else:
            raise TransactionCorruptionError(
                f"unsupported journal phase: {journal.phase}"
            )

    def _commit_journal(self, journal: Journal) -> None:
        # Guard the whole forward replay before even the first source target.
        # Unlike destination hooks this never runs during rollback or cleanup.
        guarded = any(target.publication_recheck is not None
                      and "commit_guard" in target.publication_recheck
                      for target in journal.targets)
        try:
            if guarded and self._pre_commit_hook is None:
                raise TransactionError("commit guard required but no hook is installed")
            if self._pre_commit_hook is not None:
                self._pre_commit_hook(journal)
        except Exception as exc:
            # The saved observation must not be silently replaced by a newly
            # planned one. Preserve staging/backups for a later trusted retry.
            raise self._incomplete_error(journal, exc) from exc
        if journal.phase == "prepared":
            journal.phase = "committing"
            self._save_journal(journal)
        try:
            for target in journal.targets:
                self._commit_target(journal, target)
        except Exception as cause:
            if journal.pending_rename_thaw is not None:
                raise
            journal.phase = "rolling_back"
            self._save_journal(journal)
            try:
                self._rollback(journal)
            except Exception as rollback_error:  # noqa: BLE001 - both failures must remain observable
                raise ExceptionGroup(
                    "commit and rollback failed", [cause, rollback_error]
                )
            raise
        journal.phase = "cleanup"
        self._save_journal(journal)
        self._emit("before_cleanup", None)
        self._cleanup_committed(journal)

    def _run_pre_write_hook(
        self,
        target: JournalTarget,
        *,
        active_thaw: RenameThawRecord | None = None,
    ) -> None:
        """Run the publication recheck for one target about to be written.

        Targets without a payload proceed untouched, so callers that never
        set one observe byte-identical behavior. A payload without an
        installed hook fails closed before any write for the target. The
        hook also runs on crash replay, where live may already hold the
        desired bytes; the hook receives the whole target so it can
        recognize both the planned preimage and the desired state. When
        ``active_thaw`` is provided, the hook runs with the active journaled
        root-mode thaw in scope so boundary checks still enforce frozen
        ancestors and tree contents without false-rejecting the temporary
        owner-write bit.
        """

        if target.publication_recheck is None:
            return
        if self._pre_write_hook is None:
            raise TransactionError(
                "publication recheck required but no hook is installed: "
                f"{target.target_class}/{target.identifier}"
            )
        if active_thaw is None:
            self._pre_write_hook(target)
            return
        token = _ACTIVE_RENAME_THAW.set((target, active_thaw))
        try:
            self._pre_write_hook(target)
        finally:
            _ACTIVE_RENAME_THAW.reset(token)

    def _hook_owned_live_digest(self, target: JournalTarget, live: Path) -> str:
        """Digest a hook-owned live destination, classifying failures.

        A digest failure after the entry hook passed means the boundary
        moved in between, so the hook runs again and its refusal names
        the move. When the hook passes too, the failure is genuine and
        the original error propagates.
        """

        try:
            return _target_digest(target, live)
        except Exception as digest_error:  # noqa: BLE001 - classified below
            try:
                self._run_pre_write_hook(target)
            except Exception:
                raise
            raise digest_error

    def _commit_target(self, journal: Journal, target: JournalTarget) -> None:
        self._assert_mutation_witness()
        if _shared_key(target) is not None:
            self._commit_shared_block(journal, target)
            return
        live = Path(target.live_path)
        backup = Path(target.backup_path)
        staged = Path(target.staged_path) if target.staged_path is not None else None

        if target.state == "pending":
            self._run_pre_write_hook(target)
            backup_digest = _target_digest(target, backup)
            current = _target_digest(target, live)
            if backup_digest != ABSENT_DIGEST:
                if current not in {ABSENT_DIGEST, target.desired_digest}:
                    raise TransactionCorruptionError(
                        f"target has both backup and unknown live bytes: {target.target_class}/{target.identifier}"
                    )
                self._verify_expected_at(target, backup)
                target.backup_digest = backup_digest
                target.state = "backed_up"
                self._save_journal(journal)
            else:
                self._verify_expected_at(target, live)
                if current != ABSENT_DIGEST:
                    self._rename_target_no_replace(
                        journal,
                        target,
                        live,
                        backup,
                        expected_digest=current,
                        run_pre_write_hook=True,
                        convert_exists_to_corruption=True,
                    )
                    _sync_tree(backup)
                    self._assert_mutation_witness()
                    captured = _target_digest(target, backup)
                    if captured != current:
                        raise TransactionCorruptionError(
                            f"target changed while backing up: {target.target_class}/{target.identifier}"
                        )
                target.backup_digest = current
                self._emit("after_backup", target)
                target.state = "backed_up"
                self._save_journal(journal)

        if target.state == "backed_up":
            self._run_pre_write_hook(target)
            current = _target_digest(target, live)
            if current == target.desired_digest:
                target.state = "committed"
                self._save_journal(journal)
                self._emit("target_committed", target)
                return
            if current != ABSENT_DIGEST:
                raise TransactionCorruptionError(
                    f"unknown bytes appeared before install: {target.target_class}/{target.identifier}"
                )
            if target.desired_digest != ABSENT_DIGEST:
                if (
                    staged is None
                    or _target_digest(target, staged) != target.desired_digest
                ):
                    raise TransactionCorruptionError(
                        f"staged target changed: {target.target_class}/{target.identifier}"
                    )
                self._rename_target_no_replace(
                    journal,
                    target,
                    staged,
                    live,
                    expected_digest=target.desired_digest,
                    run_pre_write_hook=True,
                    convert_exists_to_corruption=True,
                )
                _sync_tree(live)
                self._assert_mutation_witness()
            self._emit("after_install", target)
            target.state = "committed"
            self._save_journal(journal)
            self._emit("target_committed", target)
            return

        if target.state == "committed":
            if _target_digest(target, live) != target.desired_digest:
                raise TransactionCorruptionError(
                    f"committed target changed: {target.target_class}/{target.identifier}"
                )
            return
        raise TransactionCorruptionError(
            f"invalid commit state {target.state}: {target.target_class}/{target.identifier}"
        )

    def _commit_shared_block(self, journal: Journal, target: JournalTarget) -> None:
        """Journal a project slice, never a snapshot of another writer's bytes."""
        from . import gitignore_gate
        key = _shared_key(target)
        assert key is not None
        live = Path(target.live_path)
        staged = Path(target.staged_path) if target.staged_path else None
        self._run_pre_write_hook(target)
        if target.state == "pending":
            self._verify_expected_at(target, live)
            # The preimage slice is already durably carried by the journal.
            target.backup_digest = ABSENT_DIGEST
            self._emit("after_backup", target)
            target.state = "backed_up"
            self._save_journal(journal)
        if target.state == "backed_up":
            current = _target_digest(target, live)
            if current != target.desired_digest:
                if current != target.expected_preimage_digest:
                    raise TransactionCorruptionError("Shared project block changed before install")
                if staged is None:
                    if target.desired_digest != ABSENT_DIGEST:
                        raise TransactionCorruptionError("Staged project block missing")
                    block = None
                else:
                    if _target_digest(target, staged) != target.desired_digest:
                        raise TransactionCorruptionError("Staged project block changed")
                    block = staged.read_bytes()
                self._assert_mutation_witness()
                self._run_pre_write_hook(target)
                current_bytes = gitignore_gate._exclude_bytes(live)
                gitignore_gate.write_exclude(
                    live, gitignore_gate.replace_project_block(current_bytes, key, block),
                    expected=current_bytes,
                )
                _sync_tree(live)
                self._assert_mutation_witness()
            # A crash after replacement may leave staging; replay consumes it.
            if staged is not None and staged.exists():
                if _target_digest(target, staged) != target.desired_digest:
                    raise TransactionCorruptionError("Staged project block changed")
                staged.unlink()
                _sync_directory(staged.parent)
            self._emit("after_install", target)
            target.state = "committed"
            self._save_journal(journal)
            self._emit("target_committed", target)
        if target.state != "committed" or _target_digest(target, live) != target.desired_digest:
            raise TransactionCorruptionError("Committed project block changed")

    def _rollback_shared_block(self, journal: Journal, target: JournalTarget) -> None:
        from . import gitignore_gate
        key = _shared_key(target)
        assert key is not None
        if target.state in {"pending", "rolled_back"}:
            return
        self._run_pre_write_hook(target)
        payload = target.publication_recheck
        assert payload is not None
        encoded = payload["old_block"]
        old = None if encoded is None else base64.b64decode(encoded, validate=True)
        if shared_block_digest(old) != target.expected_preimage_digest:
            raise TransactionCorruptionError("Journaled project block preimage changed")
        live = Path(target.live_path)
        current = _target_digest(target, live)
        if current not in {target.expected_preimage_digest, target.desired_digest}:
            raise TransactionCorruptionError("Shared project block changed before rollback")
        if current != target.expected_preimage_digest:
            current_bytes = gitignore_gate._exclude_bytes(live)
            data = gitignore_gate.replace_project_block(current_bytes, key, old)
            # Undo our joining newline only if the entire original file remains;
            # a subsequent writer's separator is never removed.
            if data.endswith(b"\n") and hashlib.sha256(data[:-1]).hexdigest() == payload["original_sha256"]:
                data = data[:-1]
            self._assert_mutation_witness()
            self._run_pre_write_hook(target)
            if not data and not payload["file_existed"]:
                if gitignore_gate._exclude_bytes(live) != current_bytes:
                    raise TransactionCorruptionError("Git info/exclude changed before rollback")
                live.unlink(missing_ok=True)
                _sync_directory(live.parent)
            else:
                gitignore_gate.write_exclude(live, data, expected=current_bytes)
                _sync_tree(live)
            self._assert_mutation_witness()
        self._emit("after_restore", target)
        target.state = "rolled_back"
        self._save_journal(journal)

    def _rollback(self, journal: Journal) -> None:
        self._resolve_pending_rename_thaw(journal)
        journal.phase = "rolling_back"
        self._save_journal(journal)
        for target in reversed(journal.targets):
            self._rollback_target(journal, target)
        self._remove_journal(journal)

    def _rollback_target(self, journal: Journal, target: JournalTarget) -> None:
        self._assert_mutation_witness()
        if self._target_vanished(target):
            if target.state not in {"pending", "rolled_back"}:
                self._detach_vanished(journal)
                target.state = "rolled_back"
                self._save_journal(journal)
            return
        if _shared_key(target) is not None:
            self._rollback_shared_block(journal, target)
            return
        live = Path(target.live_path)
        backup = Path(target.backup_path)
        rollback = Path(target.rollback_path)
        hook_owned = target.publication_recheck is not None
        if hook_owned:
            # Hook-owned targets recheck the publication boundary before
            # live is inspected: a moved boundary refuses as the hook's
            # refusal, never as corruption of the rollback's own digests.
            # The backup sidecar lives under the engine's staging area,
            # never under a publication destination, so it digests safely.
            backup_digest = _target_digest(target, backup)
            if target.state == "pending" and backup_digest == ABSENT_DIGEST:
                return
            if target.state in {"backed_up", "committed"}:
                self._run_pre_write_hook(target)
                current = self._hook_owned_live_digest(target, live)
            else:
                # Pending with a backup (a crash between the backup
                # rename and the state save): the hook's pending
                # semantics cannot recognize the backed-up live
                # absence, so the live check stays direct; the hook
                # still runs before the restore below, once the target
                # transitions to backed_up.
                current = _target_digest(target, live)
            rollback_digest = _target_digest(target, rollback)
        else:
            backup_digest = _target_digest(target, backup)
            current = _target_digest(target, live)
            rollback_digest = _target_digest(target, rollback)

        if target.state == "pending" and backup_digest == ABSENT_DIGEST:
            return
        if target.state == "pending":
            if current != ABSENT_DIGEST:
                raise TransactionCorruptionError(
                    f"pending target has both backup and live bytes: "
                    f"{target.target_class}/{target.identifier}"
                )
            self._verify_expected_at(target, backup)
            target.backup_digest = backup_digest
            target.state = "backed_up"
            self._save_journal(journal)
        if target.state == "rolled_back":
            return

        expected_backup = target.backup_digest
        if (
            current != ABSENT_DIGEST
            and expected_backup is not None
            and current == expected_backup
            and backup_digest == ABSENT_DIGEST
            and rollback_digest in {target.desired_digest, ABSENT_DIGEST}
        ):
            target.state = "rolled_back"
            self._save_journal(journal)
            return

        if (
            rollback_digest != ABSENT_DIGEST
            and rollback_digest != target.desired_digest
        ):
            raise TransactionCorruptionError(
                f"rollback sidecar contains unknown bytes: {target.target_class}/{target.identifier}"
            )
        if rollback_digest == ABSENT_DIGEST and current != ABSENT_DIGEST:
            if current != target.desired_digest:
                raise TransactionCorruptionError(
                    f"rollback refused unknown current bytes: {target.target_class}/{target.identifier}"
                )
            self._rename_target_no_replace(
                journal,
                target,
                live,
                rollback,
                expected_digest=target.desired_digest,
                run_pre_write_hook=True,
                convert_exists_to_corruption=True,
            )
            rollback_digest = _target_digest(target, rollback)
            if rollback_digest != target.desired_digest:
                raise TransactionCorruptionError(
                    f"rollback captured unknown bytes: {target.target_class}/{target.identifier}"
                )
        elif rollback_digest != ABSENT_DIGEST and current != ABSENT_DIGEST:
            raise TransactionCorruptionError(
                f"rollback found both live and rollback bytes: {target.target_class}/{target.identifier}"
            )
        elif (
            current == ABSENT_DIGEST
            and rollback_digest == ABSENT_DIGEST
            and target.state == "committed"
            and target.desired_digest != ABSENT_DIGEST
        ):
            raise TransactionCorruptionError(
                f"committed target disappeared before rollback: {target.target_class}/{target.identifier}"
            )

        if expected_backup is None:
            expected_backup = backup_digest
            target.backup_digest = backup_digest
        if backup_digest != expected_backup:
            raise TransactionCorruptionError(
                f"backup changed before rollback: {target.target_class}/{target.identifier}"
            )
        if backup_digest != ABSENT_DIGEST:
            if _target_digest(target, live) != ABSENT_DIGEST:
                raise TransactionCorruptionError(
                    f"rollback refused to overwrite live bytes: {target.target_class}/{target.identifier}"
                )
            self._rename_target_no_replace(
                journal,
                target,
                backup,
                live,
                expected_digest=expected_backup,
                run_pre_write_hook=True,
                convert_exists_to_corruption=True,
            )
            _sync_tree(live)
            self._assert_mutation_witness()
        self._emit("after_restore", target)
        target.state = "rolled_back"
        self._save_journal(journal)

    def _cleanup_committed(self, journal: Journal) -> None:
        for target in journal.targets:
            if self._target_vanished(target):
                continue
            if _target_digest(target, Path(target.live_path)) != target.desired_digest:
                raise TransactionCorruptionError(
                    f"cleanup refused changed target: {target.target_class}/{target.identifier}"
                )
        self._remove_journal(journal)

    def _verify_expected_at(self, target: JournalTarget, root: Path) -> None:
        if target.expected_preimage_digest is not None:
            actual = _target_digest(target, root)
            if actual != target.expected_preimage_digest:
                raise TransactionCorruptionError(
                    f"stale preimage for {target.target_class}/{target.identifier}: "
                    f"got {actual}, expected {target.expected_preimage_digest}"
                )
            return
        assert target.expected_generation is not None
        generation = (
            root if target.generation_path is None else root / target.generation_path
        )
        try:
            info = generation.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or generation.is_symlink()
                or info.st_size > 1024 * 1024
            ):
                raise OSError("unsafe generation")
            payload = generation.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise TransactionCorruptionError(
                f"generation is unavailable for {target.target_class}/{target.identifier}"
            ) from exc
        if payload != target.expected_generation:
            raise TransactionCorruptionError(
                f"stale generation for {target.target_class}/{target.identifier}"
            )

    def _build_journal(
        self, plan: TransactionPlan
    ) -> tuple[Journal, list[Path | None]]:
        if not _TRANSACTION_ID.fullmatch(plan.transaction_id):
            raise TransactionError("invalid transaction id")
        _validate_text(plan.project_identity, "project identity")
        if not plan.targets:
            raise TransactionError("transaction has no targets")

        targets = sorted(
            plan.targets,
            key=lambda target: (
                _utf8_key(target.target_class),
                _utf8_key(target.identifier),
            ),
        )
        records: list[JournalTarget] = []
        sources: list[Path | None] = []
        seen_keys: set[tuple[str, str]] = set()
        for index, target in enumerate(targets):
            _validate_text(target.target_class, "target class")
            _validate_text(target.identifier, "target identifier")
            if target.kind not in {"bytes", "entry"}:
                raise TransactionError(
                    f"target kind is invalid: {target.target_class}/{target.identifier}"
                )
            key = (target.target_class, target.identifier)
            if key in seen_keys:
                raise TransactionError(
                    f"duplicate target: {target.target_class}/{target.identifier}"
                )
            seen_keys.add(key)
            if (target.expected_preimage_digest is None) == (
                target.expected_generation is None
            ):
                raise TransactionError(
                    f"target must provide exactly one expected preimage or generation: "
                    f"{target.target_class}/{target.identifier}"
                )
            if target.kind == "entry" and target.expected_preimage_digest is None:
                raise TransactionError(
                    "entry target must provide an expected preimage digest: "
                    f"{target.target_class}/{target.identifier}"
                )
            live = _canonical_target_path(
                target.live_path,
                kind=target.kind,
                strict=False,
            )
            generation_path = _validate_generation_path(target.generation_path)
            if target.kind == "entry" and generation_path is not None:
                raise TransactionError(
                    "entry target cannot use a generation path: "
                    f"{target.target_class}/{target.identifier}"
                )
            desired_digest = ABSENT_DIGEST
            staged: Path | None = None
            source: Path | None = None
            staging_entries: list[StagingTreeEntry] = []
            if target.desired_path is not None:
                source = _canonical_target_path(
                    target.desired_path,
                    kind=target.kind,
                    strict=True,
                )
                if source == live:
                    raise TransactionError(f"target stages from its live path: {live}")
                desired_digest = _target_digest(target, source)
                if desired_digest == ABSENT_DIGEST:
                    raise TransactionError(f"desired target is absent: {source}")
                staging_entries = _staging_manifest(source, kind=target.kind)
                if _target_digest(target, source) != desired_digest:
                    raise TransactionCorruptionError(
                        f"desired target changed while planning: {source}"
                    )
                staged = _sidecar(live, plan.transaction_id, index, "desired")
            backup = _sidecar(live, plan.transaction_id, index, "backup")
            rollback = _sidecar(live, plan.transaction_id, index, "rollback")
            recheck: dict[str, Any] | None = None
            if target.publication_recheck is not None:
                _validate_recheck_payload(
                    target.publication_recheck,
                    subject=f"{target.target_class}/{target.identifier}",
                    corruption=False,
                )
                recheck = json.loads(json.dumps(target.publication_recheck))
            records.append(
                JournalTarget(
                    target_class=target.target_class,
                    identifier=target.identifier,
                    kind=target.kind,
                    live_path=str(live),
                    staged_path=str(staged) if staged is not None else None,
                    staged_source=str(source) if source is not None else None,
                    staging_entries=staging_entries,
                    backup_path=str(backup),
                    rollback_path=str(rollback),
                    expected_preimage_digest=target.expected_preimage_digest,
                    expected_generation=target.expected_generation,
                    generation_path=generation_path,
                    desired_digest=desired_digest,
                    publication_recheck=recheck,
                )
            )
            sources.append(source)

        _validate_namespace_independence(
            self.home,
            self.journal_root,
            plan.transaction_id,
            records,
            corruption=False,
        )
        for record in records:
            for raw in (
                record.staged_path,
                record.backup_path,
                record.rollback_path,
            ):
                if raw is None:
                    continue
                path = Path(raw)
                for reserved in (path, _cleanup_tomb(path)):
                    if _path_exists(reserved):
                        raise TransactionCorruptionError(
                            f"unowned transaction sidecar exists: {reserved}"
                        )

        generations = dict(plan.generation_digests or {})
        for generation_key, digest in generations.items():
            _validate_text(generation_key, "generation key")
            _validate_digest(digest, "generation digest")
        ordered_classes = list(dict.fromkeys(target.target_class for target in records))
        return (
            Journal(
                schema=JOURNAL_SCHEMA,
                transaction_id=plan.transaction_id,
                project_identity=plan.project_identity,
                phase="preparing",
                ordered_target_classes=ordered_classes,
                generation_digests=dict(
                    sorted(generations.items(), key=lambda item: _utf8_key(item[0]))
                ),
                targets=records,
                cleanup_sidecars=[],
            ),
            sources,
        )

    def _save_journal(self, journal: Journal, *, create: bool = False) -> None:
        self._assert_mutation_witness()
        self._validate_journal(journal)
        _ensure_safe_directory(self.journal_root)
        path = self._journal_path(journal.transaction_id)
        tomb = self._journal_tomb_path(journal.transaction_id)
        if _path_exists(tomb):
            raise TransactionCorruptionError(
                f"transaction removal is already in progress: {journal.transaction_id}"
            )
        if create and _path_exists(path):
            raise TransactionError(
                f"transaction already exists: {journal.transaction_id}"
            )
        if not create and not _path_exists(path):
            raise TransactionCorruptionError(
                f"transaction journal disappeared: {journal.transaction_id}"
            )
        temporary = (
            self.journal_root
            / f".{journal.transaction_id}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        )
        payload = _journal_bytes(journal)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
        try:
            if create:
                try:
                    _durable_journal_publish_no_replace(temporary, path)
                except FileExistsError as exc:
                    raise TransactionError(
                        f"transaction already exists: {journal.transaction_id}"
                    ) from exc
            else:
                _durable_journal_replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        self._assert_mutation_witness()

    def _load_journal(self, transaction_id: str) -> Journal:
        journal, deleting = self._load_journal_record(transaction_id)
        if deleting:
            raise TransactionError(
                f"transaction removal is in progress: {transaction_id}"
            )
        return journal

    def _load_journal_record(self, transaction_id: str) -> tuple[Journal, bool]:
        if not _TRANSACTION_ID.fullmatch(transaction_id):
            raise TransactionError("invalid transaction id")
        path, deleting = self._journal_record_path(transaction_id)
        try:
            payload = _read_bounded_regular(path, limit=16 * 1024 * 1024)
        except OSError as exc:
            raise TransactionError(f"cannot read journal {transaction_id}") from exc
        try:
            raw = protocol_json.loads_compatible(payload)
            journal = _journal_from_dict(raw)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise TransactionCorruptionError(
                f"invalid journal {transaction_id}"
            ) from exc
        if journal.transaction_id != transaction_id:
            raise TransactionCorruptionError(
                "journal filename transaction id does not match embedded "
                f"transaction id: {transaction_id} != {journal.transaction_id}"
            )
        self._validate_journal(journal)
        if payload != _journal_bytes(journal):
            raise TransactionCorruptionError(
                f"journal is not canonical: {transaction_id}"
            )
        if deleting:
            self._validate_journal_removal_ready(
                journal,
                require_cleanup_removed=True,
            )
        return journal, deleting

    def _validate_journal(self, journal: Journal) -> None:
        if journal.schema != JOURNAL_SCHEMA or not _TRANSACTION_ID.fullmatch(
            journal.transaction_id
        ):
            raise TransactionCorruptionError("invalid journal schema or transaction id")
        _validate_text(journal.project_identity, "journal project identity")
        self._validate_detached_roots(journal)
        if journal.phase not in {
            "preparing",
            "prepared",
            "committing",
            "cleanup",
            "rolling_back",
        }:
            raise TransactionCorruptionError(f"invalid journal phase: {journal.phase}")
        if not isinstance(journal.ordered_target_classes, list) or not all(
            isinstance(value, str) for value in journal.ordered_target_classes
        ):
            raise TransactionCorruptionError("journal target classes are invalid")
        if not isinstance(journal.generation_digests, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in journal.generation_digests.items()
        ):
            raise TransactionCorruptionError("journal generation digests are invalid")
        if list(journal.generation_digests) != sorted(
            journal.generation_digests, key=_utf8_key
        ):
            raise TransactionCorruptionError(
                "journal generation digests are not canonical"
            )
        for generation_key, digest in journal.generation_digests.items():
            _validate_text(generation_key, "journal generation key")
            _validate_digest(digest, "journal generation digest")
        if not isinstance(journal.targets, list) or not journal.targets:
            raise TransactionCorruptionError("journal targets are invalid")
        if not all(
            isinstance(target, JournalTarget)
            and isinstance(target.target_class, str)
            and isinstance(target.identifier, str)
            and target.kind in {"bytes", "entry"}
            for target in journal.targets
        ):
            raise TransactionCorruptionError("journal target key is invalid")
        sorted_targets = sorted(
            journal.targets,
            key=lambda target: (
                _utf8_key(target.target_class),
                _utf8_key(target.identifier),
            ),
        )
        if journal.targets != sorted_targets:
            raise TransactionCorruptionError(
                "journal targets are not deterministically ordered"
            )
        expected_classes = list(
            dict.fromkeys(target.target_class for target in journal.targets)
        )
        if journal.ordered_target_classes != expected_classes:
            raise TransactionCorruptionError("journal target classes are not canonical")
        seen: set[tuple[str, str]] = set()
        for index, target in enumerate(journal.targets):
            if not isinstance(target.target_class, str) or not isinstance(
                target.identifier, str
            ):
                raise TransactionCorruptionError("journal target key is invalid")
            _validate_text(target.target_class, "journal target class")
            _validate_text(target.identifier, "journal target identifier")
            key = (target.target_class, target.identifier)
            if target.kind not in {"bytes", "entry"}:
                raise TransactionCorruptionError(
                    f"journal target kind is invalid: {key}"
                )
            if key in seen:
                raise TransactionCorruptionError(f"duplicate journal target: {key}")
            seen.add(key)
            if not all(
                isinstance(value, str)
                for value in (
                    target.live_path,
                    target.backup_path,
                    target.rollback_path,
                    target.desired_digest,
                )
            ):
                raise TransactionCorruptionError(
                    f"journal target paths are invalid: {key}"
                )
            if target.staged_path is not None and not isinstance(
                target.staged_path, str
            ):
                raise TransactionCorruptionError(
                    f"journal staged path is invalid: {key}"
                )
            if target.staged_source is not None and not isinstance(
                target.staged_source, str
            ):
                raise TransactionCorruptionError(
                    f"journal staging source is invalid: {key}"
                )
            live = Path(target.live_path)
            if not live.is_absolute() or Path(os.path.abspath(live)) != live:
                raise TransactionCorruptionError(f"journal live path is invalid: {key}")
            # Targets carrying a publication recheck skip the
            # resolve-based comparison: the pre-write hook owns their
            # boundary (frozen ancestor identities plus the boundary
            # recheck, before every forward write and every rollback
            # restore), and a boundary move the hook manages must not
            # read as journal corruption.
            if target.publication_recheck is None:
                try:
                    canonical_live = _canonical_target_path(
                        live,
                        kind=target.kind,
                        strict=False,
                    )
                except TransactionError as exc:
                    raise TransactionCorruptionError(
                        f"journal live path is invalid: {key}"
                    ) from exc
                if canonical_live != live:
                    raise TransactionCorruptionError(
                        f"journal live path is invalid: {key}"
                    )
            _validate_digest(target.desired_digest, "desired digest")
            expected_staged = (
                None
                if target.desired_digest == ABSENT_DIGEST
                else str(_sidecar(live, journal.transaction_id, index, "desired"))
            )
            if (
                target.staged_path != expected_staged
                or target.backup_path
                != str(_sidecar(live, journal.transaction_id, index, "backup"))
                or target.rollback_path
                != str(_sidecar(live, journal.transaction_id, index, "rollback"))
            ):
                raise TransactionCorruptionError(
                    f"journal sidecar path is invalid: {key}"
                )
            _validate_staging_record(
                target,
                key,
                preparing=journal.phase == "preparing",
            )
            if target.backup_digest is not None:
                if not isinstance(target.backup_digest, str):
                    raise TransactionCorruptionError(f"backup digest is invalid: {key}")
                _validate_digest(target.backup_digest, "backup digest")
            if target.state not in {"pending", "backed_up", "committed", "rolled_back"}:
                raise TransactionCorruptionError(
                    f"invalid target state: {target.state}"
                )
            if (target.expected_preimage_digest is None) == (
                target.expected_generation is None
            ):
                raise TransactionCorruptionError(
                    f"invalid expectation for journal target: {key}"
                )
            if target.kind == "entry" and target.expected_preimage_digest is None:
                raise TransactionCorruptionError(
                    f"entry journal target has no preimage digest: {key}"
                )
            if target.expected_preimage_digest is not None:
                if not isinstance(target.expected_preimage_digest, str):
                    raise TransactionCorruptionError(
                        f"preimage digest is invalid: {key}"
                    )
                _validate_digest(target.expected_preimage_digest, "preimage digest")
            if target.expected_generation is not None:
                if not isinstance(target.expected_generation, str):
                    raise TransactionCorruptionError(f"generation is invalid: {key}")
                _validate_text(target.expected_generation, "expected generation")
            if target.generation_path is not None and not isinstance(
                target.generation_path, str
            ):
                raise TransactionCorruptionError(f"generation path is invalid: {key}")
            _validate_generation_path(target.generation_path)
            if target.kind == "entry" and target.generation_path is not None:
                raise TransactionCorruptionError(
                    f"entry journal target has a generation path: {key}"
                )
            if target.publication_recheck is not None:
                _validate_recheck_payload(
                    target.publication_recheck,
                    subject=f"{target.target_class}/{target.identifier}",
                    corruption=True,
                )
        _validate_namespace_independence(
            self.home,
            self.journal_root,
            journal.transaction_id,
            journal.targets,
            corruption=True,
        )
        states = {target.state for target in journal.targets}
        if journal.phase in {"preparing", "prepared"} and states != {"pending"}:
            raise TransactionCorruptionError(
                f"journal phase {journal.phase} has advanced target state"
            )
        if journal.phase == "committing" and "rolled_back" in states:
            raise TransactionCorruptionError("committing journal has rolled-back state")
        if journal.phase == "cleanup" and states != {"committed"}:
            raise TransactionCorruptionError(
                "cleanup journal has incomplete target state"
            )
        self._validate_cleanup_sidecars(journal)
        self._validate_pending_rename_thaw(journal)

    @staticmethod
    def _validate_detached_roots(journal: Journal) -> None:
        """Only recorded worktree or Git common directory paths can be given up."""
        roots = journal.detached_roots
        recorded = {
            value
            for target in journal.targets
            if target.publication_recheck is not None
            and target.publication_recheck.get("kind") in {"git-common-exclude", "git-common-exclude-block"}
            for value in (target.publication_recheck.get("project"), target.publication_recheck.get("root"))
            if isinstance(value, str)
        }
        if (not isinstance(roots, list) or roots != sorted(set(roots), key=_utf8_key)
                or any(not isinstance(root, str) or root not in recorded or not Path(root).is_absolute()
                       for root in roots)):
            raise TransactionCorruptionError("journal detached roots are invalid")

    def _validate_pending_rename_thaw(self, journal: Journal) -> None:
        record = journal.pending_rename_thaw
        if record is None:
            return
        if (
            not isinstance(record, RenameThawRecord)
            or not isinstance(record.target_index, int)
            or isinstance(record.target_index, bool)
            or not 0 <= record.target_index < len(journal.targets)
            or not isinstance(record.source_path, str)
            or not isinstance(record.destination_path, str)
            or not isinstance(record.original_mode, int)
            or isinstance(record.original_mode, bool)
            or not 0 <= record.original_mode <= 0o7777
            or bool(record.original_mode & stat.S_IWUSR)
            or not isinstance(record.thawed_mode, int)
            or isinstance(record.thawed_mode, bool)
            or record.thawed_mode != (record.original_mode | stat.S_IWUSR)
            or not isinstance(record.expected_digest, str)
            or record.expected_digest == ABSENT_DIGEST
        ):
            raise TransactionCorruptionError(
                "journal pending rename thaw metadata is invalid"
            )
        _validate_digest(record.expected_digest, "pending rename thaw digest")
        target = journal.targets[record.target_index]
        pair = (record.source_path, record.destination_path)
        if journal.cleanup_sidecars:
            if journal.phase not in {"preparing", "prepared", "cleanup", "rolling_back"}:
                raise TransactionCorruptionError(
                    "journal pending rename thaw is invalid for phase"
                )
            matched = any(
                cleanup.target_index == record.target_index
                and cleanup.state == "pending"
                and (cleanup.path, cleanup.tomb_path) == pair
                and cleanup.expected_digest == record.expected_digest
                for cleanup in journal.cleanup_sidecars
            )
            if not matched:
                raise TransactionCorruptionError(
                    "journal pending rename thaw does not match pending cleanup sidecar"
                )
            return
        if journal.phase == "committing":
            if target.state == "pending":
                if pair != (target.live_path, target.backup_path) or (
                    target.expected_preimage_digest is not None
                    and record.expected_digest != target.expected_preimage_digest
                ):
                    raise TransactionCorruptionError(
                        "journal pending rename thaw does not match backup rename"
                    )
                return
            if target.state == "backed_up":
                if (
                    target.staged_path is None
                    or pair != (target.staged_path, target.live_path)
                    or record.expected_digest != target.desired_digest
                ):
                    raise TransactionCorruptionError(
                        "journal pending rename thaw does not match publish rename"
                    )
                return
            raise TransactionCorruptionError(
                "journal pending rename thaw is invalid for target commit state"
            )
        if journal.phase == "rolling_back":
            if target.state in {"backed_up", "committed"}:
                if (
                    pair == (target.live_path, target.rollback_path)
                    and record.expected_digest == target.desired_digest
                ):
                    return
                if (
                    pair == (target.backup_path, target.live_path)
                    and target.backup_digest is not None
                    and record.expected_digest == target.backup_digest
                ):
                    return
            raise TransactionCorruptionError(
                "journal pending rename thaw does not match rollback rename"
            )
        raise TransactionCorruptionError(
            "journal pending rename thaw is invalid for journal phase"
        )

    def _resolve_pending_rename_thaw(self, journal: Journal) -> None:
        record = journal.pending_rename_thaw
        if record is None:
            return
        self._assert_mutation_witness()
        target = journal.targets[record.target_index]
        if self._target_vanished(target):
            self._detach_vanished(journal)
            journal.pending_rename_thaw = None
            self._save_journal(journal)
            return
        source = Path(record.source_path)
        destination = Path(record.destination_path)
        if (
            record.source_path == target.live_path
            or record.destination_path == target.live_path
        ):
            self._run_pre_write_hook(target, active_thaw=record)
        source_exists = _path_exists(source)
        destination_exists = _path_exists(destination)
        if source_exists and destination_exists:
            raise TransactionCorruptionError(
                "interrupted rename thaw has both source and destination: "
                f"{source} -> {destination}"
            )
        if not source_exists and not destination_exists:
            raise TransactionCorruptionError(
                "interrupted rename thaw target disappeared: "
                f"{source} -> {destination}"
            )
        present = destination if destination_exists else source
        _set_directory_mode_durably(
            present,
            record.original_mode,
            allowed_modes={record.original_mode, record.thawed_mode},
        )
        if _target_digest(target, present) != record.expected_digest:
            raise TransactionCorruptionError(
                f"interrupted rename thaw changed tree digest: {present}"
            )
        journal.pending_rename_thaw = None
        self._save_journal(journal)
        self._emit("rename_thaw_recovered", target)

    def _rename_target_no_replace(
        self,
        journal: Journal,
        target: JournalTarget,
        source: Path,
        destination: Path,
        *,
        expected_digest: str,
        run_pre_write_hook: bool,
        convert_exists_to_corruption: bool,
    ) -> None:
        target_index = next(
            index
            for index, candidate in enumerate(journal.targets)
            if candidate is target
        )
        self._assert_mutation_witness()
        if run_pre_write_hook:
            self._run_pre_write_hook(target)
        try:
            _native_rename_no_replace(source, destination)
        except FileExistsError as exc:
            if convert_exists_to_corruption:
                raise TransactionCorruptionError(
                    f"transaction destination exists: {destination}"
                ) from exc
            raise
        except OSError as original_error:
            if not _should_retry_darwin_directory_rename(source, original_error):
                raise
            before = source.lstat()
            original_mode = stat.S_IMODE(before.st_mode)
            thawed_mode = original_mode | stat.S_IWUSR
            journal.pending_rename_thaw = RenameThawRecord(
                target_index=target_index,
                source_path=str(source),
                destination_path=str(destination),
                original_mode=original_mode,
                thawed_mode=thawed_mode,
                expected_digest=expected_digest,
            )
            self._save_journal(journal)
            self._emit("before_rename_thaw", target)
            _set_directory_mode_durably(
                source,
                thawed_mode,
                allowed_modes={original_mode, thawed_mode},
            )
            self._emit("after_rename_thaw", target)
            self._assert_mutation_witness()
            if run_pre_write_hook:
                self._run_pre_write_hook(
                    target, active_thaw=journal.pending_rename_thaw
                )
            try:
                _native_rename_no_replace(source, destination)
            except Exception as retry_error:
                _set_directory_mode_durably(
                    source,
                    original_mode,
                    allowed_modes={original_mode, thawed_mode},
                )
                if _target_digest(target, source) != expected_digest:
                    raise TransactionCorruptionError(
                        f"transaction target changed during failed rename thaw: {source}"
                    ) from retry_error
                journal.pending_rename_thaw = None
                self._save_journal(journal)
                if isinstance(retry_error, FileExistsError):
                    if convert_exists_to_corruption:
                        raise TransactionCorruptionError(
                            f"transaction destination exists: {destination}"
                        ) from retry_error
                    raise
                raise original_error from None
            _sync_directory(destination.parent)
            if source.parent != destination.parent:
                _sync_directory(source.parent)
            self._emit("after_thawed_rename", target)
            self._assert_mutation_witness()
            _set_directory_mode_durably(
                destination,
                original_mode,
                allowed_modes={original_mode, thawed_mode},
            )
            self._emit("after_rename_restore", target)
            if _target_digest(target, destination) != expected_digest:
                raise TransactionCorruptionError(
                    f"transaction target changed during rename thaw: {destination}"
                )
            journal.pending_rename_thaw = None
            self._save_journal(journal)
            self._assert_mutation_witness()
            return
        _sync_directory(destination.parent)
        if source.parent != destination.parent:
            _sync_directory(source.parent)
        self._assert_mutation_witness()

    def _validate_cleanup_sidecars(self, journal: Journal) -> None:
        if not isinstance(journal.cleanup_sidecars, list):
            raise TransactionCorruptionError("journal cleanup sidecars are invalid")
        if not journal.cleanup_sidecars:
            return
        states = {target.state for target in journal.targets}
        removal_ready = (
            (journal.phase in {"preparing", "prepared"} and states == {"pending"})
            or (journal.phase == "cleanup" and states == {"committed"})
            or (
                journal.phase == "rolling_back" and states <= {"pending", "rolled_back"}
            )
        )
        if not removal_ready:
            raise TransactionCorruptionError(
                "journal cleanup began before target state was removal-ready"
            )
        expected_specs = _cleanup_sidecar_specs(journal.targets)
        if len(journal.cleanup_sidecars) != len(expected_specs):
            raise TransactionCorruptionError(
                "journal cleanup sidecar set is incomplete"
            )
        for cleanup, (target_index, role, expected_path) in zip(
            journal.cleanup_sidecars,
            expected_specs,
            strict=True,
        ):
            if (
                not isinstance(cleanup, JournalCleanupSidecar)
                or not isinstance(cleanup.target_index, int)
                or isinstance(cleanup.target_index, bool)
                or cleanup.target_index != target_index
                or cleanup.role != role
                or not isinstance(cleanup.path, str)
                or cleanup.path != str(expected_path)
                or not isinstance(cleanup.tomb_path, str)
                or cleanup.tomb_path != str(_cleanup_tomb(expected_path))
                or not isinstance(cleanup.expected_digest, str)
            ):
                raise TransactionCorruptionError(
                    "journal cleanup sidecar identity is invalid"
                )
            _validate_digest(cleanup.expected_digest, "cleanup sidecar digest")
            allowed = _allowed_cleanup_digests(
                journal,
                journal.targets[target_index],
                role,
            )
            unfinished_staging = journal.phase == "preparing" and role == "staged"
            if cleanup.expected_digest not in allowed and not unfinished_staging:
                raise TransactionCorruptionError(
                    "journal cleanup sidecar digest is not owned by the "
                    f"transaction: {cleanup.path}"
                )
            if cleanup.state not in {"pending", "tombed", "removed"}:
                raise TransactionCorruptionError(
                    f"journal cleanup state is invalid: {cleanup.path}"
                )
            if (
                not isinstance(cleanup.writable_index, int)
                or isinstance(cleanup.writable_index, bool)
                or cleanup.writable_index < 0
                or not isinstance(cleanup.writable_active, bool)
            ):
                raise TransactionCorruptionError(
                    f"journal cleanup writable progress is invalid: {cleanup.path}"
                )
            _validate_cleanup_manifest_record(
                cleanup.expected_digest,
                cleanup.entries,
                kind=journal.targets[target_index].kind,
            )
            writable_count = len(_cleanup_writable_order(cleanup.entries))
            if cleanup.writable_index > writable_count or (
                cleanup.writable_active and cleanup.writable_index == writable_count
            ):
                raise TransactionCorruptionError(
                    f"journal cleanup writable index is invalid: {cleanup.path}"
                )
            if cleanup.state == "pending" and (
                cleanup.writable_index != 0 or cleanup.writable_active
            ):
                raise TransactionCorruptionError(
                    f"cleanup became writable before it was tombed: {cleanup.path}"
                )
            if cleanup.state == "removed" and (
                cleanup.writable_index != writable_count or cleanup.writable_active
            ):
                raise TransactionCorruptionError(
                    f"removed cleanup has incomplete writable progress: {cleanup.path}"
                )
            if cleanup.expected_digest == ABSENT_DIGEST:
                if cleanup.state != "removed":
                    raise TransactionCorruptionError(
                        f"absent cleanup sidecar is not removed: {cleanup.path}"
                    )
            elif cleanup.state == "pending" and not cleanup.entries:
                raise TransactionCorruptionError(
                    f"pending cleanup sidecar has no entries: {cleanup.path}"
                )

    def _discard_prepared(self, journal: Journal) -> None:
        self._resolve_pending_rename_thaw(journal)
        if not journal.cleanup_sidecars:
            self._validate_preparing_staging(journal)
        self._remove_journal(journal)

    def _validate_preparing_staging(self, journal: Journal) -> None:
        if journal.phase != "preparing":
            return
        for target in journal.targets:
            if not self._target_vanished(target):
                _validate_preparing_staging_target(target)

    def _prepare_sidecar_cleanup(self, journal: Journal) -> None:
        if journal.cleanup_sidecars:
            return
        self._validate_preparing_staging(journal)
        cleanup_sidecars: list[JournalCleanupSidecar] = []
        for target_index, role, path in _cleanup_sidecar_specs(journal.targets):
            target = journal.targets[target_index]
            tomb = _cleanup_tomb(path)
            if self._target_vanished(target):
                # The containing directory and all of its children are absent.
                # Record that observation before cleaning any remaining sidecars.
                self._detach_vanished(journal)
                if journal.phase == "cleanup" and role == "backup":
                    target.backup_digest = ABSENT_DIGEST
                cleanup_sidecars.append(JournalCleanupSidecar(
                    target_index, role, str(path), str(tomb), ABSENT_DIGEST, [], "removed",
                ))
                continue
            if _path_exists(tomb):
                raise TransactionCorruptionError(
                    f"unrecorded cleanup tomb exists: {tomb}"
                )
            actual = _target_digest(target, path)
            allowed = _allowed_cleanup_digests(
                journal,
                journal.targets[target_index],
                role,
            )
            unfinished_staging = journal.phase == "preparing" and role == "staged"
            if actual not in allowed and not unfinished_staging:
                raise TransactionCorruptionError(
                    f"changed or unrecorded cleanup bytes: {path}"
                )
            entries = _cleanup_manifest(path, kind=target.kind)
            if _target_digest(target, path) != actual:
                raise TransactionCorruptionError(
                    f"cleanup sidecar changed while journaling: {path}"
                )
            cleanup_sidecars.append(
                JournalCleanupSidecar(
                    target_index=target_index,
                    role=role,
                    path=str(path),
                    tomb_path=str(tomb),
                    expected_digest=actual,
                    entries=entries,
                    state="removed" if actual == ABSENT_DIGEST else "pending",
                )
            )
        self._validate_preparing_staging(journal)
        journal.cleanup_sidecars = cleanup_sidecars
        self._save_journal(journal)
        self._emit("cleanup_journaled", None)

    def _discard_sidecars(self, journal: Journal, *, persist: bool) -> None:
        for cleanup in journal.cleanup_sidecars:
            if cleanup.state != "removed" or self._target_vanished(journal.targets[cleanup.target_index]):
                continue
            path = Path(cleanup.path)
            tomb = Path(cleanup.tomb_path)
            if _path_exists(path) or _path_exists(tomb):
                raise TransactionCorruptionError(
                    "removed cleanup namespace reappeared after ownership was "
                    f"relinquished: {path}"
                )

        for cleanup in journal.cleanup_sidecars:
            self._assert_mutation_witness()
            target = journal.targets[cleanup.target_index]
            path = Path(cleanup.path)
            tomb = Path(cleanup.tomb_path)
            if cleanup.state == "removed":
                continue
            if self._target_vanished(target):
                self._detach_vanished(journal)
                cleanup.state = "removed"
                cleanup.writable_index = len(_cleanup_writable_order(cleanup.entries))
                cleanup.writable_active = False
                if persist:
                    self._save_journal(journal)
                continue

            if cleanup.state == "pending":
                current = _target_digest(target, path)
                tomb_digest = _target_digest(target, tomb)
                if current != ABSENT_DIGEST and tomb_digest != ABSENT_DIGEST:
                    raise TransactionCorruptionError(
                        f"cleanup sidecar and tomb both exist: {path}"
                    )
                if current == cleanup.expected_digest:
                    if tomb_digest != ABSENT_DIGEST:
                        raise TransactionCorruptionError(
                            f"unrecorded cleanup tomb bytes: {tomb}"
                        )
                    _validate_cleanup_tree(
                        path,
                        cleanup,
                        kind=target.kind,
                        allow_partial=False,
                    )
                    try:
                        self._rename_target_no_replace(
                            journal,
                            target,
                            path,
                            tomb,
                            expected_digest=cleanup.expected_digest,
                            run_pre_write_hook=False,
                            convert_exists_to_corruption=False,
                        )
                    except FileExistsError as exc:
                        raise TransactionCorruptionError(
                            f"cleanup tomb already exists: {tomb}"
                        ) from exc
                    self._emit("sidecar_tombed", target)
                elif current == ABSENT_DIGEST and tomb_digest != ABSENT_DIGEST:
                    _validate_cleanup_tree(
                        tomb,
                        cleanup,
                        kind=target.kind,
                        allow_partial=False,
                    )
                    if tomb_digest != cleanup.expected_digest:
                        raise TransactionCorruptionError(
                            f"changed cleanup bytes: {tomb}"
                        )
                else:
                    raise TransactionCorruptionError(
                        f"changed or missing cleanup bytes: {path}"
                    )
                cleanup.state = "tombed"
                if persist:
                    self._save_journal(journal)

            if cleanup.state == "tombed":
                if _target_digest(target, path) != ABSENT_DIGEST:
                    raise TransactionCorruptionError(
                        f"canonical cleanup sidecar reappeared: {path}"
                    )
                if _path_exists(tomb):
                    self._assert_mutation_witness()
                    self._make_cleanup_tree_writable(
                        journal,
                        cleanup,
                        target,
                        persist=persist,
                    )
                    _validate_cleanup_tree(
                        tomb,
                        cleanup,
                        kind=target.kind,
                        allow_partial=True,
                    )
                    _remove_cleanup_tree(
                        tomb,
                        cleanup,
                        kind=target.kind,
                        on_removed=partial(
                            self._emit,
                            "sidecar_entry_removed",
                            target,
                        ),
                    )
                    self._assert_mutation_witness()
                if _path_exists(tomb):
                    raise TransactionCorruptionError(
                        f"cleanup tomb remains after removal: {tomb}"
                    )
                cleanup.state = "removed"
                if persist:
                    self._save_journal(journal)

    def _make_cleanup_tree_writable(
        self,
        journal: Journal,
        cleanup: JournalCleanupSidecar,
        target: JournalTarget,
        *,
        persist: bool,
    ) -> None:
        order = _cleanup_writable_order(cleanup.entries)
        if not persist and cleanup.writable_index < len(order):
            raise TransactionCorruptionError(
                f"journal tomb has incomplete writable cleanup: {cleanup.path}"
            )
        tomb = Path(cleanup.tomb_path)
        while cleanup.writable_index < len(order):
            entry = order[cleanup.writable_index]
            entry_path = _cleanup_entry_path(tomb, entry.relative_path)
            if not cleanup.writable_active:
                cleanup.writable_active = True
                self._save_journal(journal)
            writable_mode = _cleanup_writable_mode(entry)
            _validate_cleanup_entry_modes(
                entry_path,
                entry,
                {entry.mode, writable_mode},
            )
            self._emit("before_sidecar_mode_writable", target)
            if stat.S_IMODE(entry_path.lstat().st_mode) != writable_mode:
                _set_entry_mode_durably(entry_path, entry, writable_mode)
            _validate_cleanup_entry_modes(
                entry_path,
                entry,
                {writable_mode},
            )
            self._emit("sidecar_mode_writable", target)
            cleanup.writable_index += 1
            cleanup.writable_active = False
            self._save_journal(journal)

    def _remove_journal(self, journal: Journal) -> None:
        self._assert_mutation_witness()
        self._validate_journal_removal_ready(journal)
        # Sidecar discard must see the recorded sidecars: targets carrying
        # a publication recheck re-verify their boundary first, because a
        # moved ancestor hides sidecars (absent-through-link would record
        # bogus "removed" states and leak the hidden files). Targets
        # without a payload proceed untouched.
        for target in journal.targets:
            if self._target_vanished(target):
                continue
            token = _PREPARING_CLEANUP.set(target if journal.phase == "preparing" else None)
            try:
                self._run_pre_write_hook(target)
            finally:
                _PREPARING_CLEANUP.reset(token)
        path = self._journal_path(journal.transaction_id)
        tomb = self._journal_tomb_path(journal.transaction_id)
        path_exists = _path_exists(path)
        tomb_exists = _path_exists(tomb)
        if path_exists and tomb_exists:
            raise TransactionCorruptionError(
                f"transaction has both journal and removal tomb: {journal.transaction_id}"
            )
        expected = _journal_bytes(journal)
        if path_exists:
            if _read_bounded_regular(path, limit=16 * 1024 * 1024) != _journal_bytes(
                journal
            ):
                raise TransactionCorruptionError(
                    f"journal changed before removal: {journal.transaction_id}"
                )
            self._prepare_sidecar_cleanup(journal)
            self._discard_sidecars(journal, persist=True)
            if any(cleanup.state != "removed" for cleanup in journal.cleanup_sidecars):
                raise TransactionCorruptionError(
                    f"transaction cleanup is incomplete: {journal.transaction_id}"
                )
            self._emit("before_journal_tomb", None)
            expected = _journal_bytes(journal)
            if _read_bounded_regular(path, limit=16 * 1024 * 1024) != expected:
                raise TransactionCorruptionError(
                    f"journal changed before removal: {journal.transaction_id}"
                )
            try:
                self._assert_mutation_witness()
                _durable_journal_publish_no_replace(path, tomb)
            except FileExistsError as exc:
                raise TransactionCorruptionError(
                    f"transaction removal tomb already exists: {journal.transaction_id}"
                ) from exc
            self._emit("journal_tombed", None)
            tomb_exists = True
        if not tomb_exists:
            raise TransactionCorruptionError(
                f"transaction journal disappeared during removal: {journal.transaction_id}"
            )
        if _read_bounded_regular(tomb, limit=16 * 1024 * 1024) != expected:
            raise TransactionCorruptionError(
                f"journal tomb changed before removal: {journal.transaction_id}"
            )
        self._discard_sidecars(journal, persist=False)
        self._emit("before_journal_unlink", None)
        self._check_vanished_roots()
        self._assert_mutation_witness()
        tomb.unlink()
        _sync_directory(self.journal_root)
        self._assert_mutation_witness()

    def _finish_journal_removal(self, journal: Journal) -> None:
        self._remove_journal(journal)

    def _validate_journal_removal_ready(
        self,
        journal: Journal,
        *,
        require_cleanup_removed: bool = False,
    ) -> None:
        states = {target.state for target in journal.targets}
        if journal.phase in {"preparing", "prepared"}:
            ready = states == {"pending"}
        elif journal.phase == "cleanup":
            ready = states == {"committed"}
        elif journal.phase == "rolling_back":
            ready = states <= {"pending", "rolled_back"}
        else:
            ready = False
        if journal.pending_rename_thaw is not None:
            raise TransactionCorruptionError(
                f"journal has unresolved rename thaw: {journal.transaction_id}"
            )
        if not ready:
            raise TransactionCorruptionError(
                f"journal is not ready for durable removal: {journal.transaction_id}"
            )
        if require_cleanup_removed and (
            not journal.cleanup_sidecars
            or any(cleanup.state != "removed" for cleanup in journal.cleanup_sidecars)
        ):
            raise TransactionCorruptionError(
                "journal removal tomb does not own completed sidecar cleanup: "
                f"{journal.transaction_id}"
            )

    def _journal_ids(self, *, failures: list[TransactionError] | None = None) -> list[str]:
        try:
            before = self.journal_root.lstat()
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise TransactionError(
                f"cannot inspect transaction state: {self.journal_root}"
            ) from exc
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
            raise TransactionCorruptionError(
                f"transaction state is not a safe directory: {self.journal_root}"
            )
        try:
            paths = list(self.journal_root.iterdir())
        except OSError as exc:
            raise TransactionError(
                f"cannot list transaction state: {self.journal_root}"
            ) from exc
        records: dict[str, str] = {}
        unsafe: set[str] = set()
        for path in sorted(paths, key=lambda path: _utf8_key(path.name)):
            name = path.name
            if name.endswith(".json.delete"):
                transaction_id = name[: -len(".json.delete")]
            elif name.endswith(".json"):
                transaction_id = name[: -len(".json")]
            else:
                continue
            try:
                entry = path.lstat()
                if stat.S_ISLNK(entry.st_mode) or not stat.S_ISREG(entry.st_mode):
                    raise TransactionCorruptionError(f"journal is not a regular file: {path.name}")
                if not _TRANSACTION_ID.fullmatch(transaction_id):
                    raise TransactionCorruptionError(f"invalid journal filename: {path.name}")
                previous = records.setdefault(transaction_id, name)
                if previous != name:
                    raise TransactionCorruptionError(f"transaction has multiple journal records: {transaction_id}")
            except (TransactionError, OSError) as exc:
                if isinstance(exc, TransactionError):
                    error = exc
                elif isinstance(exc, FileNotFoundError):
                    # Listed, then gone: a publication finished while the names were read.
                    error = TransactionStateChangedError(
                        f"transaction state changed while scanning: {self.journal_root}"
                    )
                else:
                    error = TransactionError(f"cannot inspect transaction journal: {path.name}")
                if failures is None:
                    if error is exc:
                        raise
                    raise error from exc
                failures.append(error)
                unsafe.add(transaction_id)
        try:
            after = self.journal_root.lstat()
        except OSError as exc:
            raise TransactionStateChangedError(
                f"transaction state changed while scanning: {self.journal_root}"
            ) from exc
        if (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise TransactionStateChangedError(
                f"transaction state changed while scanning: {self.journal_root}"
            )
        return sorted(records.keys() - unsafe, key=_utf8_key)

    def _journal_record_path(self, transaction_id: str) -> tuple[Path, bool]:
        path = self._journal_path(transaction_id)
        tomb = self._journal_tomb_path(transaction_id)
        path_exists = _path_exists(path)
        tomb_exists = _path_exists(tomb)
        if path_exists and tomb_exists:
            raise TransactionCorruptionError(
                f"transaction has both journal and removal tomb: {transaction_id}"
            )
        if path_exists:
            return path, False
        if tomb_exists:
            return tomb, True
        raise TransactionError(f"cannot read journal {transaction_id}")

    def _journal_path(self, transaction_id: str) -> Path:
        return self.journal_root / f"{transaction_id}.json"

    def _journal_tomb_path(self, transaction_id: str) -> Path:
        return self.journal_root / f"{transaction_id}.json.delete"

    @contextmanager
    def _witness_scope(self, lock: HomeLockWitness) -> Iterator[None]:
        if self._active_witness is not None:
            raise TransactionError("transaction engine lock witness is already active")
        lock.assert_held()
        witness_identity = self._witness_home_identity(lock)
        engine_identity = canonical_manager_home_identity(self.home)
        if witness_identity != engine_identity:
            raise TransactionError(
                "manager-home lock witness identity does not match transaction "
                f"engine home: {witness_identity} != {engine_identity}"
            )
        self._active_witness = lock
        self._active_home_identity = engine_identity
        try:
            yield
            lock.assert_held()
            self._assert_active_witness_home(lock)
        finally:
            self._active_witness = None
            self._active_home_identity = None

    def _assert_mutation_witness(self) -> None:
        if self._active_witness is not None:
            self._active_witness.assert_held()
            self._assert_active_witness_home(self._active_witness)

    @staticmethod
    def _witness_home_identity(lock: HomeLockWitness) -> str:
        witness_identity = lock.home_identity
        if not isinstance(witness_identity, str):
            raise TransactionError("manager-home lock witness identity is invalid")
        return witness_identity

    def _assert_active_witness_home(self, lock: HomeLockWitness) -> None:
        witness_identity = self._witness_home_identity(lock)
        if (
            self._active_home_identity is None
            or witness_identity != self._active_home_identity
        ):
            raise TransactionError(
                "manager-home lock witness identity changed while the transaction "
                "engine was active"
            )

    def _emit(self, point: str, target: JournalTarget | None) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point, target)
        self._assert_mutation_witness()


def digest_target(path: Path, *, kind: TargetKind = "bytes") -> str:
    """Digest a byte tree or one manager-owned final directory entry."""
    if kind not in {"bytes", "entry"}:
        raise TransactionError(f"invalid transaction target kind: {kind}")
    if kind == "bytes":
        return digest_path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ABSENT_DIGEST
    if not stat.S_ISLNK(info.st_mode):
        return digest_path(path)
    try:
        destination = os.readlink(path)
        encoded = destination.encode("utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        raise TransactionError(f"cannot read transaction link target: {path}") from exc
    if not destination or "\x00" in destination:
        raise TransactionError(f"invalid transaction link target: {path}")
    digest = hashlib.sha256(_DIGEST_DOMAIN)
    _write_digest_entry(digest, b"l", "", 0, len(encoded))
    digest.update(encoded)
    current = path.lstat()
    if (
        not stat.S_ISLNK(current.st_mode)
        or not os.path.samestat(info, current)
        or os.readlink(path) != destination
    ):
        raise TransactionCorruptionError(
            f"transaction target changed while digesting: {path}"
        )
    return "sha256:" + digest.hexdigest()


def _shared_key(target: JournalTarget | MutableTarget) -> str | None:
    payload = target.publication_recheck
    if payload is None or payload.get("kind") != "git-common-exclude-block":
        return None
    key = payload.get("block_key")
    if not isinstance(key, str) or re.fullmatch(r"[0-9a-f]{64}", key) is None:
        raise TransactionCorruptionError("Invalid shared project block key")
    if target.kind != "bytes" or target.target_class != "mcp-gitignore":
        raise TransactionCorruptionError("Invalid shared project block target")
    from . import gitignore_gate
    try:
        encoded = payload["old_block"]
        if encoded is not None and not isinstance(encoded, str):
            raise ValueError("invalid preimage encoding")
        old = None if encoded is None else base64.b64decode(encoded, validate=True)
        if old is not None and gitignore_gate.project_block(old, key) != old:
            raise ValueError("invalid preimage block")
        if shared_block_digest(old) != target.expected_preimage_digest:
            raise ValueError("invalid preimage digest")
        if type(payload["file_existed"]) is not bool:
            raise ValueError("invalid file presence")
        original = payload["original_sha256"]
        if not isinstance(original, str) or re.fullmatch(r"[0-9a-f]{64}", original) is None:
            raise ValueError("invalid original file digest")
    except (ValueError, KeyError, gitignore_gate.ExcludeError) as exc:
        raise TransactionCorruptionError("Invalid shared project block preimage") from exc
    return key


def shared_block_digest(data: bytes | None) -> str:
    return ABSENT_DIGEST if data is None else "sha256:" + hashlib.sha256(
        b"csk-git-exclude-project-v1\0" + data
    ).hexdigest()


def _target_digest(target: JournalTarget | MutableTarget, path: Path) -> str:
    key = _shared_key(target)
    if key is not None:
        from . import gitignore_gate
        if path == Path(target.live_path):
            return shared_block_digest(gitignore_gate.project_block(gitignore_gate._exclude_bytes(path), key))
        if not _path_exists(path):
            return ABSENT_DIGEST
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise TransactionCorruptionError("Unsafe shared block sidecar")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(info, opened):
                raise TransactionCorruptionError("Shared block sidecar changed while opening")
            data = stream.read()
            after = os.fstat(stream.fileno())
        # Path and handle timestamps have different semantics on Windows.
        # Compare read stability using handle metadata; the path pins identity.
        if (not os.path.samestat(opened, after)
                or not os.path.samestat(after, path.lstat())
                or after.st_size != opened.st_size
                or after.st_mtime_ns != opened.st_mtime_ns
                or (os.name != "nt" and after.st_ctime_ns != opened.st_ctime_ns)):
            raise TransactionCorruptionError("Shared block sidecar changed while reading")
        return shared_block_digest(data)
    return digest_target(path, kind=target.kind)


def _target_digest_recognizing_thaw(
    target: JournalTarget,
    path: Path,
) -> str:
    """Digest a target path, accounting for an active journaled root-mode thaw.

    Outside a pre-write hook invoked with an active ``RenameThawRecord``, this
    delegates directly to ``_target_digest``. While the hook is running for an
    active thaw whose source or destination is ``path``, and only when ``path``
    is a real non-symlink directory carrying ``record.thawed_mode`` whose
    content and child modes hash to ``record.expected_digest`` under
    ``record.original_mode``, this returns ``record.expected_digest``. Any
    other mode, link, or subtree change falls through to the real on-disk
    digest so the boundary check refuses.
    """
    active = _ACTIVE_RENAME_THAW.get()
    if active is not None and _shared_key(target) is None:
        active_target, record = active
        if (
            active_target is target
            and str(path) in {record.source_path, record.destination_path}
        ):
            try:
                info = path.lstat()
            except FileNotFoundError:
                return ABSENT_DIGEST
            if (
                stat.S_ISDIR(info.st_mode)
                and not stat.S_ISLNK(info.st_mode)
                and _permission_identity(info)
                == _permission_mode_identity(record.thawed_mode)
            ):
                restored_digest = _digest_path(
                    path,
                    root_mode_override=record.original_mode,
                )
                if restored_digest == record.expected_digest:
                    return restored_digest
    return _target_digest(target, path)


def digest_path(path: Path, *, excluded: Collection[Path] = ()) -> str:
    """Digest a tree; ``excluded`` subtrees are left out of an otherwise identical digest."""
    return _digest_path(path, excluded=excluded)


def _digest_path(
    path: Path,
    *,
    root_mode_override: int | None = None,
    excluded: Collection[Path] = (),
) -> str:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ABSENT_DIGEST
    digest = hashlib.sha256(_DIGEST_DOMAIN)
    if stat.S_ISREG(info.st_mode) and root_mode_override is None:
        _digest_file(digest, path, "", info)
    elif stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
        root_mode = (
            _permission_identity(info)
            if root_mode_override is None
            else _permission_mode_identity(root_mode_override)
        )
        _write_digest_entry(digest, b"d", "", root_mode, 0)
        entries = sorted(
            (entry for entry in path.rglob("*")),
            key=lambda entry: _utf8_key(entry.relative_to(path).as_posix()),
        )
        for entry in entries:
            if excluded and any(entry == skip or skip in entry.parents for skip in excluded):
                continue
            entry_info = entry.lstat()
            relative = entry.relative_to(path).as_posix()
            if stat.S_ISDIR(entry_info.st_mode) and not entry.is_symlink():
                _write_digest_entry(
                    digest, b"d", relative, _permission_identity(entry_info), 0
                )
            elif stat.S_ISREG(entry_info.st_mode):
                _digest_file(digest, entry, relative, entry_info)
            else:
                raise TransactionError(f"unsafe transaction tree entry: {entry}")
    else:
        raise TransactionError(f"unsafe transaction target: {path}")
    return "sha256:" + digest.hexdigest()


def _digest_file(digest: Any, path: Path, relative: str, info: os.stat_result) -> None:
    _write_digest_entry(
        digest, b"f", relative, _permission_identity(info), info.st_size
    )
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(handle.fileno())
    if (
        not os.path.samestat(info, after)
        or after.st_size != info.st_size
        or _permission_identity(after) != _permission_identity(info)
    ):
        raise TransactionCorruptionError(
            f"transaction target changed while digesting: {path}"
        )
    current = path.lstat()
    if not os.path.samestat(after, current):
        raise TransactionCorruptionError(
            f"transaction target changed while digesting: {path}"
        )


def _entry_content_digest(path: Path, info: os.stat_result) -> str:
    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(
            f"transaction entry is not a regular file: {path}"
        )
    digest = hashlib.sha256(_ENTRY_CONTENT_DOMAIN)
    digest.update(struct.pack(">Q", info.st_size))
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(handle.fileno())
    current = path.lstat()
    if (
        not os.path.samestat(info, after)
        or not os.path.samestat(after, current)
        or after.st_size != info.st_size
        or _permission_identity(after) != _permission_identity(info)
    ):
        raise TransactionCorruptionError(
            f"transaction entry changed while digesting: {path}"
        )
    return "sha256:" + digest.hexdigest()


def _write_digest_entry(
    digest: Any, kind: bytes, relative: str, mode: int, size: int
) -> None:
    encoded = relative.encode("utf-8", errors="strict")
    digest.update(kind)
    digest.update(struct.pack(">Q", len(encoded)))
    digest.update(encoded)
    digest.update(struct.pack(">IQ", mode, size))


def _copy_target(source: Path, destination: Path) -> None:
    if _path_exists(destination):
        raise TransactionCorruptionError(
            f"transaction staging path exists: {destination}"
        )
    _require_safe_staging_parent(destination.parent)
    info = source.lstat()
    if stat.S_ISREG(info.st_mode):
        shutil.copyfile(source, destination, follow_symlinks=False)
        destination.chmod(stat.S_IMODE(info.st_mode))
        _sync_regular(destination)
    elif stat.S_ISDIR(info.st_mode) and not source.is_symlink():
        shutil.copytree(source, destination, symlinks=True)
        for entry in destination.rglob("*"):
            entry_info = entry.lstat()
            if entry.is_symlink() or not (
                stat.S_ISREG(entry_info.st_mode) or stat.S_ISDIR(entry_info.st_mode)
            ):
                _remove_path(destination)
                raise TransactionError(f"unsafe staged transaction entry: {entry}")
        _sync_tree(destination)
    else:
        raise TransactionError(f"unsafe staged transaction source: {source}")
    _sync_directory(destination.parent)


def _sync_tree(path: Path) -> None:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        _sync_directory(path.parent)
        return
    if stat.S_ISREG(info.st_mode):
        _sync_regular(path)
        _sync_directory(path.parent)
        return
    for entry in sorted(
        path.rglob("*"), key=lambda value: len(value.parts), reverse=True
    ):
        if entry.is_file() and not entry.is_symlink():
            _sync_regular(entry)
        elif entry.is_dir() and not entry.is_symlink():
            _sync_directory(entry)
    _sync_directory(path)
    _sync_directory(path.parent)


def _is_windows() -> bool:
    return os.name == "nt"


def _is_darwin() -> bool:
    return not _is_windows() and sys.platform == "darwin"


def _permission_mode_identity(mode: int) -> int:
    if _is_windows():
        # Windows chmod can only change the read-only attribute. The remaining
        # POSIX permission bits reported by stat are not settable identities.
        return stat.S_IWRITE if mode & stat.S_IWRITE else 0
    return mode


def _permission_identity(info: os.stat_result) -> int:
    """Return the permission state a stat result actually witnesses.

    On Windows the executable bits are synthesized by ``os.stat`` from the
    file name extension (``.bat``, ``.cmd``, ``.com``, ``.exe``), so the same
    bytes report ``0o777`` through a path and ``0o666`` through ``os.fstat``,
    and a staged copy reports a different mode than its live ``.cmd`` name.
    Reducing to the settable identity keeps digests and change detection
    anchored to permission state the platform can actually hold, and is a
    no-op on POSIX.
    """
    return _permission_mode_identity(stat.S_IMODE(info.st_mode))


def _link_is_directory(info: os.stat_result) -> bool:
    """Return whether a symlink was created as a Windows directory link.

    Windows encodes the link type in the reparse point itself, and a file link
    that resolves to a directory cannot be traversed at all (``os.stat`` fails
    with ``ERROR_ACCESS_DENIED``). The link type must therefore come from the
    link, not from resolving its destination, which is still dangling while the
    link is staged. POSIX links carry no type, so the answer is always False.
    """
    attributes = getattr(info, "st_file_attributes", None)
    if attributes is None:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_DIRECTORY)


def _permission_mode_is_allowed(mode: int, allowed_modes: set[int]) -> bool:
    identity = _permission_mode_identity(mode)
    return any(
        identity == _permission_mode_identity(allowed) for allowed in allowed_modes
    )


def _sync_regular(path: Path) -> None:
    if _is_windows():
        _windows_sync_regular(path)
        return
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


# On Windows (CPython 3.12+) a path stat and a handle stat of one unchanged
# file can disagree on st_ctime_ns. Compare like with like there by leaving it
# out; POSIX keeps the full revision.
_HANDLE_CTIME_UNRELIABLE = os.name == "nt"


class FileRevision(NamedTuple):
    device: int
    inode: int
    mode: int
    uid: int
    gid: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def from_stat(cls, info: os.stat_result) -> FileRevision:
        return cls(info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                   info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def _compared(self) -> tuple[int, ...]:
        return tuple(self)[:-1] if _HANDLE_CTIME_UNRELIABLE else tuple(self)

    def still_at(self, path: Path) -> bool:
        try:
            return self._compared() == self.from_stat(path.lstat())._compared()
        except FileNotFoundError:
            return False


def preserve_replacement_owner(fd: int, uid: int, gid: int) -> None:
    """Keep POSIX ownership on a private stage, or refuse before publication."""
    if sys.platform != "win32" and os.name == "posix":
        staged = os.fstat(fd)
        if (staged.st_uid, staged.st_gid) != (uid, gid):
            os.fchown(fd, uid if staged.st_uid != uid else -1, gid if staged.st_gid != gid else -1)


def _sync_directory(path: Path) -> None:
    if _is_windows():
        _windows_sync_directory(path)
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _durable_journal_publish_no_replace(source: Path, destination: Path) -> None:
    _native_rename_no_replace(source, destination)
    _sync_directory(destination.parent)
    if source.parent != destination.parent:
        _sync_directory(source.parent)


def _durable_journal_replace(source: Path, destination: Path) -> None:
    if _is_windows():
        _windows_move_file(
            source,
            destination,
            _MOVEFILE_REPLACE_EXISTING | _MOVEFILE_WRITE_THROUGH,
        )
    else:
        os.replace(source, destination)
    _sync_directory(destination.parent)
    if source.parent != destination.parent:
        _sync_directory(source.parent)


def _rename_no_replace(source: Path, destination: Path) -> None:
    try:
        _native_rename_no_replace(source, destination)
    except FileExistsError as exc:
        raise TransactionCorruptionError(
            f"transaction destination exists: {destination}"
        ) from exc
    _sync_directory(destination.parent)
    if source.parent != destination.parent:
        _sync_directory(source.parent)


def _native_rename_no_replace(source: Path, destination: Path) -> None:
    """Atomically rename without replacing a competing destination."""
    if _is_darwin():
        _darwin_rename_no_replace(source, destination)
        return
    if _is_windows():
        _windows_rename_no_replace(source, destination)
        return
    if sys.platform.startswith("linux"):
        _linux_rename_no_replace(source, destination)
        return
    raise TransactionError(f"atomic no-replace rename is unsupported on {sys.platform}")


def _should_retry_darwin_directory_rename(source: Path, exc: OSError) -> bool:
    """Return whether a darwin rename failure should trigger single-directory thaw.

    Only real non-symlink directories lacking owner write permission on macOS
    that failed with EACCES or EPERM qualify.
    """
    if not _is_darwin():
        return False
    if exc.errno not in {errno.EACCES, errno.EPERM}:
        return False
    try:
        info = source.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return False
    return not bool(stat.S_IMODE(info.st_mode) & stat.S_IWUSR)


def _set_directory_mode_durably(
    path: Path,
    mode: int,
    *,
    allowed_modes: set[int],
) -> None:
    """Durably transition one non-symlink directory's mode under inode witness."""
    try:
        before = path.lstat()
    except FileNotFoundError as exc:
        raise TransactionCorruptionError(
            f"transaction directory disappeared before mode change: {path}"
        ) from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
        raise TransactionCorruptionError(
            f"transaction directory mode target is not a real directory: {path}"
        )
    if not _permission_mode_is_allowed(stat.S_IMODE(before.st_mode), allowed_modes):
        raise TransactionCorruptionError(
            f"transaction directory mode changed unexpectedly: {path}"
        )
    if _is_windows():
        if not _permission_mode_is_allowed(stat.S_IMODE(before.st_mode), {mode}):
            path.chmod(mode)
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or not os.path.samestat(before, current)
            or not _permission_mode_is_allowed(stat.S_IMODE(current.st_mode), {mode})
        ):
            raise TransactionCorruptionError(
                f"transaction directory changed while setting mode: {path}"
            )
        _sync_directory(path)
        _sync_directory(path.parent)
        return

    no_follow = getattr(os, "O_NOFOLLOW", 0)
    witness_fd = os.open(path, os.O_RDONLY | no_follow)
    try:
        opened = os.fstat(witness_fd)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not os.path.samestat(before, opened)
            or not _permission_mode_is_allowed(
                stat.S_IMODE(opened.st_mode), allowed_modes
            )
        ):
            raise TransactionCorruptionError(
                f"transaction directory changed while opening: {path}"
            )
        if stat.S_IMODE(opened.st_mode) != mode:
            path.chmod(mode)
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or not os.path.samestat(opened, current)
            or stat.S_IMODE(current.st_mode) != mode
        ):
            raise TransactionCorruptionError(
                f"transaction directory changed while setting mode: {path}"
            )
        os.fsync(witness_fd)
    finally:
        os.close(witness_fd)
    _sync_directory(path.parent)


def _darwin_rename_no_replace(source: Path, destination: Path) -> None:
    libc: Any = ctypes.CDLL(None, use_errno=True)
    try:
        renamex_np: Any = libc.renamex_np
    except AttributeError as exc:
        raise TransactionError(
            "atomic no-replace rename is unavailable on macOS"
        ) from exc
    renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    renamex_np.restype = ctypes.c_int
    ctypes.set_errno(0)
    if renamex_np(os.fsencode(source), os.fsencode(destination), 0x00000004) != 0:
        _raise_posix_rename_error(ctypes.get_errno(), source, destination)


def _linux_rename_no_replace(source: Path, destination: Path) -> None:
    libc: Any = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2: Any = libc.renameat2
    except AttributeError as exc:
        raise TransactionError(
            "atomic no-replace rename is unavailable on Linux"
        ) from exc
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    if (
        renameat2(
            -100,
            os.fsencode(source),
            -100,
            os.fsencode(destination),
            0x00000001,
        )
        != 0
    ):
        error_number = ctypes.get_errno()
        if error_number == errno.ENOSYS:
            raise TransactionError(
                "atomic no-replace rename is unavailable on this Linux kernel"
            )
        _raise_posix_rename_error(error_number, source, destination)


def _windows_rename_no_replace(source: Path, destination: Path) -> None:
    _windows_move_file(source, destination, _MOVEFILE_WRITE_THROUGH)


def _windows_move_file(source: Path, destination: Path, flags: int) -> None:
    win_dll: Any = ctypes.WinDLL  # type: ignore[attr-defined]
    get_last_error: Any = ctypes.get_last_error  # type: ignore[attr-defined]
    format_error: Any = ctypes.FormatError  # type: ignore[attr-defined]
    kernel32: Any = win_dll("kernel32", use_last_error=True)
    move_file_ex: Any = kernel32.MoveFileExW
    move_file_ex.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    move_file_ex.restype = ctypes.c_int
    if move_file_ex(str(source), str(destination), flags):
        return
    error_number = int(get_last_error())
    if not flags & _MOVEFILE_REPLACE_EXISTING and error_number in {
        _ERROR_FILE_EXISTS,
        _ERROR_ALREADY_EXISTS,
    }:
        raise FileExistsError(
            errno.EEXIST,
            f"destination already exists: {destination}",
            str(destination),
        )
    raise OSError(
        error_number,
        f"{format_error(error_number)}: {source} -> {destination}",
    )


def _windows_sync_regular(path: Path) -> None:
    try:
        _windows_flush_path(
            path,
            desired_access=_GENERIC_WRITE,
            flags_and_attributes=_FILE_FLAG_OPEN_REPARSE_POINT,
            ignored_flush_errors=frozenset(),
        )
    except OSError as exc:
        if exc.errno != _ERROR_ACCESS_DENIED:
            raise
        _windows_flush_path(
            path,
            desired_access=_GENERIC_READ,
            flags_and_attributes=_FILE_FLAG_OPEN_REPARSE_POINT,
            ignored_flush_errors=frozenset(
                {_ERROR_ACCESS_DENIED, _ERROR_INVALID_HANDLE}
            ),
        )


def _windows_sync_directory(path: Path) -> None:
    _windows_flush_path(
        path,
        desired_access=_GENERIC_READ,
        flags_and_attributes=_FILE_FLAG_BACKUP_SEMANTICS,
        ignored_flush_errors=frozenset({_ERROR_ACCESS_DENIED, _ERROR_INVALID_HANDLE}),
    )


def _windows_flush_path(
    path: Path,
    *,
    desired_access: int,
    flags_and_attributes: int,
    ignored_flush_errors: frozenset[int],
) -> None:
    win_dll: Any = ctypes.WinDLL  # type: ignore[attr-defined]
    get_last_error: Any = ctypes.get_last_error  # type: ignore[attr-defined]
    format_error: Any = ctypes.FormatError  # type: ignore[attr-defined]
    kernel32: Any = win_dll("kernel32", use_last_error=True)
    create_file: Any = kernel32.CreateFileW
    create_file.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
    ]
    create_file.restype = ctypes.c_void_p
    flush_file_buffers: Any = kernel32.FlushFileBuffers
    flush_file_buffers.argtypes = [ctypes.c_void_p]
    flush_file_buffers.restype = ctypes.c_int
    close_handle: Any = kernel32.CloseHandle
    close_handle.argtypes = [ctypes.c_void_p]
    close_handle.restype = ctypes.c_int

    handle = create_file(
        str(path),
        desired_access,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        None,
        _OPEN_EXISTING,
        flags_and_attributes,
        None,
    )
    if handle in {None, ctypes.c_void_p(-1).value}:
        error_number = int(get_last_error())
        raise OSError(
            error_number,
            f"{format_error(error_number)}: cannot open for durability: {path}",
        )

    flush_error = 0
    if not flush_file_buffers(handle):
        flush_error = int(get_last_error())
    close_error = 0
    if not close_handle(handle):
        close_error = int(get_last_error())
    if flush_error and flush_error not in ignored_flush_errors:
        raise OSError(
            flush_error,
            f"{format_error(flush_error)}: cannot flush for durability: {path}",
        )
    if close_error:
        raise OSError(
            close_error,
            f"{format_error(close_error)}: cannot close durability handle: {path}",
        )


def _raise_posix_rename_error(
    error_number: int, source: Path, destination: Path
) -> None:
    if error_number in {errno.EEXIST, errno.ENOTEMPTY}:
        raise FileExistsError(
            errno.EEXIST,
            os.strerror(errno.EEXIST),
            str(destination),
        )
    if error_number == 0:
        error_number = errno.EIO
    raise OSError(
        error_number,
        f"{os.strerror(error_number)}: {source} -> {destination}",
    )


def _require_safe_staging_parent(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise TransactionError(
            f"transaction staging parent does not exist: {path}"
        ) from exc
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(
            f"transaction staging parent is not a safe directory: {path}"
        )


def _remove_path(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
        if not _is_windows():
            # Private staged copies of sealed runtime trees may carry 0555
            # directories; grant owner rwx top-down on real directories only.
            for directory, dirnames, _filenames in os.walk(path, topdown=True, followlinks=False):
                current = Path(directory)
                current_info = current.lstat()
                if stat.S_ISDIR(current_info.st_mode) and not stat.S_ISLNK(current_info.st_mode):
                    current.chmod(stat.S_IMODE(current_info.st_mode) | stat.S_IRWXU)
                dirnames[:] = [
                    name
                    for name in dirnames
                    if not (current / name).is_symlink()
                ]
        shutil.rmtree(path)
    else:
        path.unlink()
    _sync_directory(path.parent)


def _directory_provably_absent(path: Path) -> bool:
    """An ENOENT below real directories proves absence. Link traversal never does."""
    if not path.is_absolute() or ".." in path.parts or path == path.parent:
        return False
    # The common case is a live project. Its discovery and identity checks
    # remain with the regular shared lock and publication hook.
    try:
        path.lstat()
    except FileNotFoundError:
        pass
    else:
        return False
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            return True
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise TransactionCorruptionError(f"Cannot prove missing directory through a linked or non-directory path: {part}")
    return False


def _path_exists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _ensure_safe_directory(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        parent = path.parent
        if parent == path:
            raise TransactionError(
                f"transaction state has no directory ancestor: {path}"
            )
        _ensure_safe_directory(parent)
        path.mkdir(mode=0o700)
        _sync_directory(path)
        _sync_directory(parent)
        return
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(
            f"transaction state is not a safe directory: {path}"
        )


def _read_bounded_regular(path: Path, *, limit: int) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_size > limit:
        raise TransactionCorruptionError(
            f"journal is not a bounded regular file: {path}"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = protocol_json._open_regular(os.fspath(path), flags)
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise TransactionCorruptionError(f"journal changed while opening: {path}")
        if after.st_size > limit:
            raise TransactionCorruptionError(f"journal exceeds the size limit: {path}")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            payload = protocol_json._read_bounded(handle, limit)
    finally:
        os.close(fd)
    if len(payload) > limit:
        raise TransactionCorruptionError(f"journal exceeds the size limit: {path}")
    current = path.lstat()
    if not os.path.samestat(after, current):
        raise TransactionCorruptionError(f"journal changed while reading: {path}")
    return payload


def read_journal_target_version(
    target: JournalTarget, *, desired: bool, limit: int,
) -> bytes | None:
    """Read pinned bytes from staging/backup or the matching live generation.

    The caller must validate the journal and its publication boundary first.
    A missing or changed generation is never interpreted as an empty document.
    """
    if target.kind != "bytes":
        raise TransactionCorruptionError("journal target is not a byte document")
    expected = target.desired_digest if desired else target.expected_preimage_digest
    if expected == ABSENT_DIGEST:
        return None
    sidecar = target.staged_path if desired else target.backup_path
    paths = ([Path(sidecar)] if sidecar is not None else []) + [Path(target.live_path)]
    for path in paths:
        if digest_target(path) != expected:
            continue
        data = _read_bounded_regular(path, limit=limit)
        if digest_target(path) != expected:
            raise TransactionCorruptionError("journal target changed while reading")
        return data
    raise TransactionCorruptionError("journal target generation is unavailable")


def sidecar_pattern(transaction_id: str) -> str:
    """Name pattern of every sidecar the transaction places beside a target."""
    identity = hashlib.sha256(
        b"csk-transaction-sidecar-v1\0" + transaction_id.encode()
    ).hexdigest()[:32]
    return f".csk-txn-{identity}-*"


def _sidecar(live: Path, transaction_id: str, index: int, suffix: str) -> Path:
    prefix = sidecar_pattern(transaction_id)[:-1]
    return live.parent / f"{prefix}{index:03d}.{suffix}"


def _cleanup_tomb(path: Path) -> Path:
    return path.with_name(f"{path.name}.delete")


def _cleanup_sidecar_specs(
    targets: list[JournalTarget],
) -> list[tuple[int, CleanupRole, Path]]:
    result: list[tuple[int, CleanupRole, Path]] = []
    for target_index in reversed(range(len(targets))):
        target = targets[target_index]
        roles: tuple[tuple[CleanupRole, str | None], ...] = (
            ("staged", target.staged_path),
            ("backup", target.backup_path),
            ("rollback", target.rollback_path),
        )
        for role, raw in roles:
            if raw is not None:
                result.append((target_index, role, Path(raw)))
    return result


def _allowed_cleanup_digests(
    journal: Journal,
    target: JournalTarget,
    role: CleanupRole,
) -> set[str]:
    if journal.phase == "cleanup":
        if role == "backup":
            if target.backup_digest is None:
                raise TransactionCorruptionError(
                    "committed target has no recorded backup digest"
                )
            return {target.backup_digest}
        return {ABSENT_DIGEST}
    if journal.phase in {"preparing", "prepared"}:
        if role == "staged":
            return {ABSENT_DIGEST, target.desired_digest}
        return {ABSENT_DIGEST}
    if journal.phase == "rolling_back":
        if role in {"staged", "rollback"}:
            return {ABSENT_DIGEST, target.desired_digest}
        return {ABSENT_DIGEST}
    raise TransactionCorruptionError(
        f"journal phase cannot own cleanup bytes: {journal.phase}"
    )


def _staging_manifest(path: Path, *, kind: TargetKind) -> list[StagingTreeEntry]:
    try:
        root_info = path.lstat()
    except FileNotFoundError as exc:
        raise TransactionCorruptionError(f"staging source disappeared: {path}") from exc
    if stat.S_ISLNK(root_info.st_mode):
        if kind != "entry":
            raise TransactionError(f"unsafe staged transaction source: {path}")
        return [_staging_tree_entry(path, "", root_info, allow_link=True)]
    if stat.S_ISREG(root_info.st_mode):
        return [_staging_tree_entry(path, "", root_info)]
    if not stat.S_ISDIR(root_info.st_mode) or path.is_symlink():
        raise TransactionError(f"unsafe staged transaction source: {path}")
    entries = [_staging_tree_entry(path, "", root_info)]
    descendants = sorted(
        path.rglob("*"),
        key=lambda entry: _utf8_key(entry.relative_to(path).as_posix()),
    )
    for descendant in descendants:
        entries.append(
            _staging_tree_entry(
                descendant,
                descendant.relative_to(path).as_posix(),
                descendant.lstat(),
            )
        )
    return entries


def _staging_tree_entry(
    path: Path,
    relative_path: str,
    info: os.stat_result,
    *,
    allow_link: bool = False,
) -> StagingTreeEntry:
    if stat.S_ISLNK(info.st_mode):
        if not allow_link or relative_path:
            raise TransactionError(f"unsafe staged transaction entry: {path}")
        try:
            destination = os.readlink(path)
            encoded = destination.encode("utf-8", errors="strict")
        except (OSError, UnicodeError) as exc:
            raise TransactionError(
                f"cannot read staged transaction link: {path}"
            ) from exc
        if not destination or "\x00" in destination:
            raise TransactionError(f"invalid staged transaction link: {path}")
        current = path.lstat()
        if (
            not stat.S_ISLNK(current.st_mode)
            or not os.path.samestat(info, current)
            or os.readlink(path) != destination
        ):
            raise TransactionCorruptionError(
                f"staging entry changed while inspecting: {path}"
            )
        return StagingTreeEntry(
            relative_path=relative_path,
            kind="link",
            mode=0,
            size=len(encoded),
            digest=None,
            link_target=destination,
            link_is_directory=_link_is_directory(info),
        )
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        digest = _entry_content_digest(path, info)
        current = path.lstat()
        if (
            not os.path.samestat(info, current)
            or current.st_size != info.st_size
            or stat.S_IMODE(current.st_mode) != mode
        ):
            raise TransactionCorruptionError(
                f"staging entry changed while inspecting: {path}"
            )
        return StagingTreeEntry(
            relative_path=relative_path,
            kind="file",
            mode=mode,
            size=info.st_size,
            digest=digest,
        )
    if stat.S_ISDIR(info.st_mode) and not path.is_symlink():
        return StagingTreeEntry(
            relative_path=relative_path,
            kind="directory",
            mode=mode,
            size=0,
            digest=None,
        )
    raise TransactionError(f"unsafe staged transaction entry: {path}")


def _staging_construction_mode(entry: StagingTreeEntry) -> int:
    if entry.kind == "link":
        return 0
    if entry.kind == "directory":
        return entry.mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR
    return entry.mode | stat.S_IRUSR | stat.S_IWUSR


def _set_entry_mode_durably(
    path: Path,
    entry: StagingTreeEntry | CleanupTreeEntry,
    mode: int,
) -> None:
    if entry.kind == "link":
        _sync_directory(path.parent)
    elif entry.kind == "file":
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        witness_fd = os.open(path, os.O_RDONLY | no_follow)
        sync_fd: int | None = None
        try:
            before = os.fstat(witness_fd)
            from .published_trees import require_exclusive_mode_change
            require_exclusive_mode_change(path, before, mode)
            try:
                sync_fd = os.open(path, os.O_RDWR | no_follow)
            except PermissionError:
                pass
            path.chmod(mode)
            current = path.lstat()
            if not os.path.samestat(before, current):
                raise TransactionCorruptionError(
                    f"transaction entry changed while setting mode: {path}"
                )
            if sync_fd is None:
                sync_fd = os.open(path, os.O_RDWR | no_follow)
            if not os.path.samestat(before, os.fstat(sync_fd)):
                raise TransactionCorruptionError(
                    f"transaction entry changed while opening for durability: {path}"
                )
            os.fsync(sync_fd)
        finally:
            if sync_fd is not None:
                os.close(sync_fd)
            os.close(witness_fd)
    else:
        path.chmod(mode)
        _sync_directory(path)
    _sync_directory(path.parent)


def _validate_staging_manifest_record(
    expected_digest: str,
    entries: list[StagingTreeEntry],
    *,
    kind: TargetKind,
) -> None:
    if not isinstance(entries, list) or not all(
        isinstance(entry, StagingTreeEntry) for entry in entries
    ):
        raise TransactionCorruptionError("journal staging entries are invalid")
    if expected_digest == ABSENT_DIGEST:
        if entries:
            raise TransactionCorruptionError(
                "absent desired target has staging entries"
            )
        return
    if not entries or entries[0].relative_path != "":
        raise TransactionCorruptionError("staging manifest has no root entry")
    relative_paths: list[str] = []
    by_relative: dict[str, StagingTreeEntry] = {}
    for entry in entries:
        if (
            not isinstance(entry.relative_path, str)
            or entry.kind not in {"file", "directory", "link"}
            or not isinstance(entry.mode, int)
            or isinstance(entry.mode, bool)
            or not 0 <= entry.mode <= 0o7777
            or not isinstance(entry.size, int)
            or isinstance(entry.size, bool)
            or entry.size < 0
        ):
            raise TransactionCorruptionError(
                "journal staging entry metadata is invalid"
            )
        if entry.relative_path:
            relative = PurePosixPath(entry.relative_path)
            if (
                relative.is_absolute()
                or ".." in relative.parts
                or relative.as_posix() != entry.relative_path
            ):
                raise TransactionCorruptionError(
                    "journal staging entry path is invalid"
                )
        if entry.relative_path in by_relative:
            raise TransactionCorruptionError(
                "journal staging entries contain a duplicate path"
            )
        if entry.kind == "file":
            if (
                not isinstance(entry.digest, str)
                or entry.digest == ABSENT_DIGEST
                or entry.link_target is not None
                or entry.link_is_directory is not None
            ):
                raise TransactionCorruptionError(
                    "journal staging file digest is invalid"
                )
            _validate_digest(entry.digest, "staging file digest")
        elif entry.kind == "directory":
            if (
                entry.digest is not None
                or entry.size != 0
                or entry.link_target is not None
                or entry.link_is_directory is not None
            ):
                raise TransactionCorruptionError(
                    "journal staging directory metadata is invalid"
                )
        elif (
            kind != "entry"
            or entry.relative_path != ""
            or entry.mode != 0
            or entry.digest is not None
            or not isinstance(entry.link_target, str)
            or not entry.link_target
            or "\x00" in entry.link_target
            or not isinstance(entry.link_is_directory, bool)
            or entry.size != len(entry.link_target.encode("utf-8", errors="strict"))
        ):
            raise TransactionCorruptionError("journal staging link metadata is invalid")
        relative_paths.append(entry.relative_path)
        by_relative[entry.relative_path] = entry
    if relative_paths != sorted(relative_paths, key=_utf8_key):
        raise TransactionCorruptionError(
            "journal staging entries are not deterministically ordered"
        )
    root = by_relative[""]
    if root.kind in {"file", "link"} and len(entries) != 1:
        raise TransactionCorruptionError(f"staging {root.kind} has descendant entries")
    for relative_path in by_relative:
        if relative_path == "":
            continue
        parent = PurePosixPath(relative_path).parent.as_posix()
        if parent == ".":
            parent = ""
        parent_entry = by_relative.get(parent)
        if parent_entry is None or parent_entry.kind != "directory":
            raise TransactionCorruptionError(
                f"journal staging entry has no directory parent: {relative_path}"
            )


def _validate_staging_record(
    target: JournalTarget,
    key: tuple[str, str],
    *,
    preparing: bool,
) -> None:
    if not isinstance(target.staging_entries, list):
        raise TransactionCorruptionError(f"journal staging entries are invalid: {key}")
    if (
        not isinstance(target.staging_active, bool)
        or not isinstance(target.staging_created, bool)
        or not isinstance(target.staging_finalize_active, bool)
    ):
        raise TransactionCorruptionError(f"journal staging flags are invalid: {key}")
    for value in (
        target.staging_index,
        target.staging_bytes,
        target.staging_write_bytes,
        target.staging_finalize_index,
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise TransactionCorruptionError(
                f"journal staging progress is invalid: {key}"
            )
    for digest_value, field in (
        (target.staging_prefix_digest, "staging prefix digest"),
        (target.staging_write_digest, "staging write digest"),
    ):
        if digest_value is not None:
            if not isinstance(digest_value, str) or digest_value == ABSENT_DIGEST:
                raise TransactionCorruptionError(f"journal {field} is invalid: {key}")
            _validate_digest(digest_value, field)

    progress_clear = (
        not target.staging_active
        and not target.staging_created
        and target.staging_bytes == 0
        and target.staging_prefix_digest is None
        and target.staging_write_bytes == 0
        and target.staging_write_digest is None
    )
    finalize_progress_clear = (
        target.staging_finalize_index == 0 and not target.staging_finalize_active
    )
    if target.desired_digest == ABSENT_DIGEST:
        if (
            target.staged_source is not None
            or target.staging_entries
            or target.staging_index != 0
            or not progress_clear
            or not finalize_progress_clear
        ):
            raise TransactionCorruptionError(
                f"removal target has staging progress: {key}"
            )
        return
    if not preparing:
        if (
            target.staged_source is not None
            or target.staging_entries
            or target.staging_index != 0
            or not progress_clear
            or not finalize_progress_clear
        ):
            raise TransactionCorruptionError(
                f"non-preparing target has staging progress: {key}"
            )
        return
    if target.staged_source is None:
        raise TransactionCorruptionError(f"preparing target has no source: {key}")
    source = Path(target.staged_source)
    try:
        canonical_source = _canonical_target_path(
            source,
            kind=target.kind,
            strict=False,
        )
    except TransactionError as exc:
        raise TransactionCorruptionError(
            f"journal staging source is invalid: {key}"
        ) from exc
    if (
        not source.is_absolute()
        or Path(os.path.abspath(source)) != source
        or (canonical_source != source)
    ):
        raise TransactionCorruptionError(f"journal staging source is invalid: {key}")
    _validate_staging_manifest_record(
        target.desired_digest,
        target.staging_entries,
        kind=target.kind,
    )
    entry_count = len(target.staging_entries)
    finalize_count = sum(entry.kind != "link" for entry in target.staging_entries)
    if (
        target.staging_index > entry_count
        or target.staging_finalize_index > finalize_count
    ):
        raise TransactionCorruptionError(f"journal staging index is invalid: {key}")
    if target.staging_index < entry_count and not finalize_progress_clear:
        raise TransactionCorruptionError(
            f"staging mode finalization began before construction completed: {key}"
        )
    if target.staging_index == entry_count:
        if target.staging_active or not progress_clear:
            raise TransactionCorruptionError(
                f"completed staging construction has active copy progress: {key}"
            )
        if (
            target.staging_finalize_active
            and target.staging_finalize_index == finalize_count
        ):
            raise TransactionCorruptionError(
                f"completed staging mode finalization is still active: {key}"
            )
        return
    if not target.staging_active:
        if not progress_clear:
            raise TransactionCorruptionError(
                f"inactive staging target has active progress: {key}"
            )
        return
    entry = target.staging_entries[target.staging_index]
    byte_progress_clear = (
        target.staging_bytes == 0
        and target.staging_prefix_digest is None
        and target.staging_write_bytes == 0
        and target.staging_write_digest is None
    )
    if entry.kind in {"directory", "link"}:
        if not byte_progress_clear:
            raise TransactionCorruptionError(
                f"{entry.kind} staging has byte progress: {key}"
            )
        return
    if not target.staging_created:
        if not byte_progress_clear:
            raise TransactionCorruptionError(
                f"uncreated staging file has byte progress: {key}"
            )
        return
    if target.staging_bytes > entry.size:
        raise TransactionCorruptionError(
            f"staging byte progress exceeds the source: {key}"
        )
    if (target.staging_bytes == 0) != (target.staging_prefix_digest is None):
        raise TransactionCorruptionError(
            f"staging prefix progress is inconsistent: {key}"
        )
    if target.staging_write_bytes == 0:
        if target.staging_write_digest is not None:
            raise TransactionCorruptionError(
                f"staging write progress is inconsistent: {key}"
            )
    else:
        expected_write_bytes = min(
            target.staging_bytes + _STAGING_COPY_CHUNK_SIZE,
            entry.size,
        )
        if (
            target.staging_write_bytes != expected_write_bytes
            or target.staging_write_bytes <= target.staging_bytes
            or target.staging_write_digest is None
        ):
            raise TransactionCorruptionError(
                f"staging write-ahead progress is not canonical: {key}"
            )


def _staging_entry_path(root: Path, relative_path: str) -> Path:
    if not relative_path:
        return root
    return root.joinpath(*PurePosixPath(relative_path).parts)


def _validate_staging_entry(path: Path, expected: StagingTreeEntry) -> None:
    _validate_staging_entry_modes(path, expected, {expected.mode})


def _validate_staging_entry_modes(
    path: Path,
    expected: StagingTreeEntry,
    allowed_modes: set[int],
) -> None:
    try:
        actual = _staging_tree_entry(
            path,
            expected.relative_path,
            path.lstat(),
            allow_link=expected.kind == "link",
        )
    except FileNotFoundError as exc:
        raise TransactionCorruptionError(
            f"recorded staging entry is missing: {path}"
        ) from exc
    if (
        actual.relative_path != expected.relative_path
        or actual.kind != expected.kind
        or actual.size != expected.size
        or actual.digest != expected.digest
        or actual.link_target != expected.link_target
        or actual.link_is_directory != expected.link_is_directory
        or not _permission_mode_is_allowed(actual.mode, allowed_modes)
    ):
        raise TransactionCorruptionError(f"staging entry changed: {path}")


def _validate_preparing_staging_target(target: JournalTarget) -> None:
    if target.desired_digest == ABSENT_DIGEST:
        return
    assert target.staged_path is not None
    staged = Path(target.staged_path)
    try:
        root_info = staged.lstat()
    except FileNotFoundError:
        if (
            target.staging_index != 0
            or target.staging_created
            or target.staging_bytes != 0
            or target.staging_prefix_digest is not None
            or target.staging_write_bytes != 0
            or target.staging_write_digest is not None
            or target.staging_finalize_index != 0
            or target.staging_finalize_active
        ):
            raise TransactionCorruptionError(
                f"preparing target lost recorded staging: "
                f"{target.target_class}/{target.identifier}"
            )
        return

    if (stat.S_ISLNK(root_info.st_mode) and target.kind == "entry") or stat.S_ISREG(
        root_info.st_mode
    ):
        paths = [staged]
    elif stat.S_ISDIR(root_info.st_mode) and not staged.is_symlink():
        paths = [staged, *staged.rglob("*")]
    else:
        raise TransactionCorruptionError(
            f"preparing target has unsafe staging: {staged}"
        )
    positions = {
        entry.relative_path: index for index, entry in enumerate(target.staging_entries)
    }
    finalization_positions = {
        position: finalization_position
        for finalization_position, position in enumerate(
            reversed(
                [
                    index
                    for index, entry in enumerate(target.staging_entries)
                    if entry.kind != "link"
                ]
            )
        )
    }
    seen: set[int] = set()
    for path in paths:
        relative_path = "" if path == staged else path.relative_to(staged).as_posix()
        position = positions.get(relative_path)
        if position is None:
            raise TransactionCorruptionError(
                f"preparing target contains unrecorded staging entry: {path}"
            )
        entry = target.staging_entries[position]
        info = path.lstat()
        if target.staging_index < len(target.staging_entries):
            if position < target.staging_index:
                _validate_staging_entry_modes(
                    path,
                    entry,
                    {_staging_construction_mode(entry)},
                )
            elif position == target.staging_index and target.staging_active:
                _validate_active_staging_entry(target, path, info, entry)
            else:
                raise TransactionCorruptionError(
                    f"preparing target contains staging beyond durable progress: {path}"
                )
        else:
            finalization_position = finalization_positions.get(position)
            if finalization_position is None:
                allowed_modes = {0}
            else:
                if finalization_position < target.staging_finalize_index:
                    allowed_modes = {entry.mode}
                elif (
                    finalization_position == target.staging_finalize_index
                    and target.staging_finalize_active
                ):
                    allowed_modes = {
                        _staging_construction_mode(entry),
                        entry.mode,
                    }
                else:
                    allowed_modes = {_staging_construction_mode(entry)}
            _validate_staging_entry_modes(path, entry, allowed_modes)
        seen.add(position)
    required_entries = min(
        len(target.staging_entries),
        target.staging_index,
    )
    for index in range(required_entries):
        if index not in seen:
            raise TransactionCorruptionError(
                f"preparing target is missing completed staging entry: "
                f"{target.staging_entries[index].relative_path}"
            )
    if (
        target.staging_active
        and target.staging_created
        and target.staging_index not in seen
    ):
        raise TransactionCorruptionError(
            f"preparing target is missing active staging entry: "
            f"{target.target_class}/{target.identifier}"
        )


def _validate_active_staging_entry(
    target: JournalTarget,
    path: Path,
    info: os.stat_result,
    entry: StagingTreeEntry,
) -> None:
    mode = stat.S_IMODE(info.st_mode)
    if entry.kind == "link":
        _validate_staging_entry(path, entry)
        return
    if entry.kind == "directory":
        if (
            not stat.S_ISDIR(info.st_mode)
            or path.is_symlink()
            or (
                target.staging_created
                and not _permission_mode_is_allowed(
                    mode,
                    {_staging_construction_mode(entry)},
                )
            )
        ):
            raise TransactionCorruptionError(
                f"preparing target contains changed active staging directory: {path}"
            )
        return
    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(
            f"preparing target contains changed active staging file: {path}"
        )
    if not target.staging_created:
        if info.st_size != 0:
            raise TransactionCorruptionError(
                f"preparing target contains bytes before durable ownership: {path}"
            )
        return
    if not _permission_mode_is_allowed(
        mode,
        {_staging_construction_mode(entry)},
    ):
        raise TransactionCorruptionError(
            f"preparing target contains changed active staging mode: {path}"
        )
    maximum_size = (
        target.staging_write_bytes
        if target.staging_write_bytes
        else target.staging_bytes
    )
    if not target.staging_bytes <= info.st_size <= maximum_size:
        raise TransactionCorruptionError(
            f"partial staging size is outside durable ownership: {path}"
        )
    assert target.staged_source is not None
    source = _staging_entry_path(
        Path(target.staged_source),
        entry.relative_path,
    )
    _validate_staging_entry(source, entry)
    staged_prefix = _staging_prefix_digest(path, info.st_size)
    source_prefix = _staging_prefix_digest(source, info.st_size)
    _validate_staging_entry(source, entry)
    if staged_prefix != source_prefix:
        raise TransactionCorruptionError(
            f"partial staging bytes changed from durable source prefix: {path}"
        )
    if (
        info.st_size == target.staging_bytes
        and info.st_size > 0
        and staged_prefix != target.staging_prefix_digest
    ):
        raise TransactionCorruptionError(
            f"partial staging bytes changed from durable progress: {path}"
        )
    if (
        target.staging_write_bytes
        and info.st_size == target.staging_write_bytes
        and staged_prefix != target.staging_write_digest
    ):
        raise TransactionCorruptionError(
            f"partial staging bytes changed from write-ahead progress: {path}"
        )


def _staging_prefix_digest(path: Path, length: int) -> str:
    try:
        before = path.lstat()
    except FileNotFoundError as exc:
        raise TransactionCorruptionError(
            f"partial staging entry disappeared: {path}"
        ) from exc
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(
            f"partial staging entry is not a regular file: {path}"
        )
    if length < 0 or length > before.st_size:
        raise TransactionCorruptionError(
            f"partial staging prefix length is invalid: {path}"
        )
    digest = hashlib.sha256(_STAGING_PREFIX_DOMAIN)
    remaining = length
    with path.open("rb") as handle:
        while remaining:
            chunk = handle.read(min(_STAGING_COPY_CHUNK_SIZE, remaining))
            if not chunk:
                raise TransactionCorruptionError(
                    f"partial staging prefix is truncated: {path}"
                )
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(handle.fileno())
    current = path.lstat()
    if (
        not os.path.samestat(before, after)
        or not os.path.samestat(after, current)
        or after.st_size != before.st_size
        or _permission_identity(after) != _permission_identity(before)
    ):
        raise TransactionCorruptionError(
            f"partial staging entry changed while reading: {path}"
        )
    return "sha256:" + digest.hexdigest()


def _cleanup_manifest(path: Path, *, kind: TargetKind) -> list[CleanupTreeEntry]:
    try:
        root_info = path.lstat()
    except FileNotFoundError:
        return []
    if stat.S_ISLNK(root_info.st_mode):
        if kind != "entry":
            raise TransactionCorruptionError(f"unsafe cleanup sidecar: {path}")
        return [_cleanup_tree_entry(path, "", root_info, allow_link=True)]
    if stat.S_ISREG(root_info.st_mode):
        return [_cleanup_tree_entry(path, "", root_info)]
    if not stat.S_ISDIR(root_info.st_mode) or path.is_symlink():
        raise TransactionCorruptionError(f"unsafe cleanup sidecar: {path}")
    entries = [_cleanup_tree_entry(path, "", root_info)]
    descendants = sorted(
        path.rglob("*"),
        key=lambda entry: _utf8_key(entry.relative_to(path).as_posix()),
    )
    for descendant in descendants:
        relative = descendant.relative_to(path).as_posix()
        entries.append(
            _cleanup_tree_entry(
                descendant,
                relative,
                descendant.lstat(),
            )
        )
    return entries


def _cleanup_tree_entry(
    path: Path,
    relative_path: str,
    info: os.stat_result,
    *,
    allow_link: bool = False,
) -> CleanupTreeEntry:
    if stat.S_ISLNK(info.st_mode):
        if not allow_link or relative_path:
            raise TransactionCorruptionError(f"unsafe cleanup tree entry: {path}")
        try:
            destination = os.readlink(path)
            destination.encode("utf-8", errors="strict")
        except (OSError, UnicodeError) as exc:
            raise TransactionCorruptionError(
                f"cannot read cleanup link entry: {path}"
            ) from exc
        if not destination or "\x00" in destination:
            raise TransactionCorruptionError(
                f"cleanup link destination is invalid: {path}"
            )
        current = path.lstat()
        if (
            not stat.S_ISLNK(current.st_mode)
            or not os.path.samestat(info, current)
            or os.readlink(path) != destination
        ):
            raise TransactionCorruptionError(
                f"cleanup link changed while inspecting: {path}"
            )
        return CleanupTreeEntry(
            relative_path=relative_path,
            kind="link",
            mode=0,
            digest=None,
            link_target=destination,
        )
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        return CleanupTreeEntry(
            relative_path=relative_path,
            kind="file",
            mode=mode,
            digest=_entry_content_digest(path, info),
        )
    if stat.S_ISDIR(info.st_mode) and not path.is_symlink():
        return CleanupTreeEntry(
            relative_path=relative_path,
            kind="directory",
            mode=mode,
            digest=None,
        )
    raise TransactionCorruptionError(f"unsafe cleanup tree entry: {path}")


def _validate_cleanup_manifest_record(
    expected_digest: str,
    entries: list[CleanupTreeEntry],
    *,
    kind: TargetKind,
) -> None:
    if not isinstance(entries, list) or not all(
        isinstance(entry, CleanupTreeEntry) for entry in entries
    ):
        raise TransactionCorruptionError("journal cleanup entries are invalid")
    if expected_digest == ABSENT_DIGEST:
        if entries:
            raise TransactionCorruptionError(
                "absent cleanup sidecar has recorded entries"
            )
        return
    if not entries or entries[0].relative_path != "":
        raise TransactionCorruptionError("cleanup sidecar manifest has no root entry")
    relative_paths: list[str] = []
    by_relative: dict[str, CleanupTreeEntry] = {}
    for entry in entries:
        if (
            not isinstance(entry.relative_path, str)
            or not isinstance(entry.kind, str)
            or entry.kind not in {"file", "directory", "link"}
            or not isinstance(entry.mode, int)
            or isinstance(entry.mode, bool)
            or not 0 <= entry.mode <= 0o7777
        ):
            raise TransactionCorruptionError(
                "journal cleanup entry metadata is invalid"
            )
        if entry.relative_path:
            relative = PurePosixPath(entry.relative_path)
            if (
                relative.is_absolute()
                or ".." in relative.parts
                or relative.as_posix() != entry.relative_path
            ):
                raise TransactionCorruptionError(
                    "journal cleanup entry path is invalid"
                )
        if entry.relative_path in by_relative:
            raise TransactionCorruptionError(
                "journal cleanup entries contain a duplicate path"
            )
        if entry.kind == "file":
            if (
                not isinstance(entry.digest, str)
                or entry.digest == ABSENT_DIGEST
                or entry.link_target is not None
            ):
                raise TransactionCorruptionError(
                    "journal cleanup file digest is invalid"
                )
            _validate_digest(entry.digest, "cleanup file digest")
        elif entry.kind == "directory":
            if entry.digest is not None or entry.link_target is not None:
                raise TransactionCorruptionError(
                    "journal cleanup directory metadata is invalid"
                )
        elif (
            kind != "entry"
            or entry.relative_path != ""
            or entry.mode != 0
            or entry.digest is not None
            or not isinstance(entry.link_target, str)
            or not entry.link_target
            or "\x00" in entry.link_target
        ):
            raise TransactionCorruptionError("journal cleanup link metadata is invalid")
        relative_paths.append(entry.relative_path)
        by_relative[entry.relative_path] = entry
    if relative_paths != sorted(relative_paths, key=_utf8_key):
        raise TransactionCorruptionError(
            "journal cleanup entries are not deterministically ordered"
        )
    root = by_relative[""]
    if root.kind in {"file", "link"} and len(entries) != 1:
        raise TransactionCorruptionError(
            f"journal cleanup {root.kind} has descendant entries"
        )
    for relative_path, entry in by_relative.items():
        if relative_path == "":
            continue
        parent = PurePosixPath(relative_path).parent.as_posix()
        if parent == ".":
            parent = ""
        parent_entry = by_relative.get(parent)
        if parent_entry is None or parent_entry.kind != "directory":
            raise TransactionCorruptionError(
                f"journal cleanup entry has no directory parent: {relative_path}"
            )


def _validate_cleanup_tree(
    path: Path,
    cleanup: JournalCleanupSidecar,
    *,
    kind: TargetKind,
    allow_partial: bool,
) -> None:
    actual_entries = _cleanup_manifest(path, kind=kind)
    expected_by_relative = {entry.relative_path: entry for entry in cleanup.entries}
    allowed_modes = _cleanup_allowed_modes(cleanup)
    for actual in actual_entries:
        expected = expected_by_relative.get(actual.relative_path)
        if expected is None:
            raise TransactionCorruptionError(
                f"unrecorded cleanup bytes: {path / actual.relative_path}"
            )
        if (
            actual.kind != expected.kind
            or actual.digest != expected.digest
            or actual.link_target != expected.link_target
            or not _permission_mode_is_allowed(
                actual.mode,
                allowed_modes[actual.relative_path],
            )
        ):
            raise TransactionCorruptionError(
                f"changed cleanup bytes: {path / actual.relative_path}"
            )
    if not allow_partial and len(actual_entries) != len(cleanup.entries):
        raise TransactionCorruptionError(f"missing cleanup bytes: {path}")


def _remove_cleanup_tree(
    path: Path,
    cleanup: JournalCleanupSidecar,
    *,
    kind: TargetKind,
    on_removed: Callable[[], None],
) -> None:
    if not _path_exists(path):
        return
    writable_order = _cleanup_writable_order(cleanup.entries)
    if cleanup.writable_index != len(writable_order) or cleanup.writable_active:
        raise TransactionCorruptionError(
            f"cleanup tree is not durably writable: {path}"
        )
    _validate_cleanup_tree(path, cleanup, kind=kind, allow_partial=True)
    expected_by_relative = {entry.relative_path: entry for entry in cleanup.entries}
    allowed_modes = _cleanup_allowed_modes(cleanup)
    root = expected_by_relative[""]
    if root.kind in {"file", "link"}:
        _validate_cleanup_entry_modes(path, root, allowed_modes[""])
        path.unlink()
        _sync_directory(path.parent)
        on_removed()
        return

    remaining = [
        entry for entry in _cleanup_manifest(path, kind=kind) if entry.relative_path
    ]
    remaining.sort(
        key=lambda entry: (
            len(PurePosixPath(entry.relative_path).parts),
            _utf8_key(entry.relative_path),
        ),
        reverse=True,
    )
    for recorded in remaining:
        entry_path = path.joinpath(*PurePosixPath(recorded.relative_path).parts)
        if not _path_exists(entry_path):
            continue
        expected = expected_by_relative[recorded.relative_path]
        _validate_cleanup_entry_modes(
            entry_path,
            expected,
            allowed_modes[recorded.relative_path],
        )
        if recorded.kind == "directory":
            entry_path.rmdir()
        else:
            entry_path.unlink()
        _sync_directory(entry_path.parent)
        on_removed()

    _validate_cleanup_entry_modes(path, root, allowed_modes[""])
    path.rmdir()
    _sync_directory(path.parent)
    on_removed()


def _cleanup_writable_order(
    entries: list[CleanupTreeEntry],
) -> list[CleanupTreeEntry]:
    return sorted(
        (entry for entry in entries if entry.kind != "link"),
        key=lambda entry: (
            len(PurePosixPath(entry.relative_path).parts) if entry.relative_path else 0,
            0 if entry.kind == "directory" else 1,
            _utf8_key(entry.relative_path),
        ),
    )


def _cleanup_writable_mode(entry: CleanupTreeEntry) -> int:
    if entry.kind == "link":
        return 0
    if entry.kind == "directory":
        return entry.mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR
    # POSIX unlink mutates the containing directory, never the file inode.
    if not _is_windows():
        return entry.mode
    return entry.mode | stat.S_IRUSR | stat.S_IWUSR


def _cleanup_allowed_modes(
    cleanup: JournalCleanupSidecar,
) -> dict[str, set[int]]:
    allowed = {entry.relative_path: {entry.mode} for entry in cleanup.entries}
    order = _cleanup_writable_order(cleanup.entries)
    for index, entry in enumerate(order):
        writable_mode = _cleanup_writable_mode(entry)
        if index < cleanup.writable_index:
            allowed[entry.relative_path] = {writable_mode}
        elif index == cleanup.writable_index and cleanup.writable_active:
            allowed[entry.relative_path] = {entry.mode, writable_mode}
    return allowed


def _cleanup_entry_path(root: Path, relative_path: str) -> Path:
    if not relative_path:
        return root
    return root.joinpath(*PurePosixPath(relative_path).parts)


def _validate_cleanup_entry_modes(
    path: Path,
    expected: CleanupTreeEntry,
    allowed_modes: set[int],
) -> None:
    try:
        actual = _cleanup_tree_entry(
            path,
            expected.relative_path,
            path.lstat(),
            allow_link=expected.kind == "link",
        )
    except FileNotFoundError as exc:
        raise TransactionCorruptionError(
            f"recorded cleanup entry is missing: {path}"
        ) from exc
    if (
        actual.kind != expected.kind
        or actual.digest != expected.digest
        or actual.link_target != expected.link_target
        or not _permission_mode_is_allowed(actual.mode, allowed_modes)
    ):
        raise TransactionCorruptionError(f"changed cleanup bytes: {path}")


def _canonical_target_path(
    path: Path,
    *,
    kind: TargetKind,
    strict: bool,
) -> Path:
    if kind not in {"bytes", "entry"}:
        raise TransactionError(f"invalid transaction target kind: {kind}")
    try:
        absolute = Path(os.path.abspath(path.expanduser()))
        if kind == "bytes":
            return absolute.resolve(strict=strict)
        if absolute.parent == absolute or not absolute.name:
            raise ValueError("entry target has no final path component")
        parent = absolute.parent.resolve(strict=strict)
        canonical = parent / absolute.name
        if strict:
            canonical.lstat()
        return canonical
    except (OSError, RuntimeError, UnicodeError, ValueError) as exc:
        raise TransactionError(f"cannot resolve transaction target: {path}") from exc


class _NamespaceProbe:
    """One namespace under validation, resolved at most once per pass.

    The scan below compares every namespace with every other one, so deriving a
    path per comparison repeats identical filesystem work O(n) times per
    namespace. Windows pays the full price: ntpath.realpath opens a handle per
    component, and one install of a few dozen targets spent minutes re-deriving
    paths it had already derived. A probe asks the same question the same way,
    once, and every comparison in the pass reads that one answer.
    """

    __slots__ = ("label", "path", "entry", "_parts", "_identity", "_identity_read")

    def __init__(self, label: str, path: Path, *, entry: bool):
        self.label = label
        self.path = path
        self.entry = entry
        self._parts: tuple[str, ...] | None = None
        self._identity: os.stat_result | None = None
        self._identity_read = False

    @property
    def parts(self) -> tuple[str, ...]:
        if self._parts is None:
            self._parts = _namespace_parts(self.path, entry=self.entry)
        return self._parts

    def identity(self) -> os.stat_result | None:
        """Physical identity, or None when there is nothing there to identify.

        A real OSError stays uncached: it aborts the whole pass, so it can only
        be asked once anyway, and caching it would hide it from a later reader.
        """
        if not self._identity_read:
            try:
                self._identity = self.path.lstat() if self.entry else self.path.stat()
            except (FileNotFoundError, NotADirectoryError):
                self._identity = None
            self._identity_read = True
        return self._identity


def _validate_namespace_independence(
    manager_home: Path,
    journal_root: Path,
    transaction_id: str,
    targets: list[JournalTarget],
    *,
    corruption: bool,
) -> None:
    home_parts = _namespace_parts(manager_home, entry=False)
    namespaces: list[_NamespaceProbe] = [
        _NamespaceProbe(
            "manager-home lock namespace", manager_home / ".lock", entry=False
        ),
        _NamespaceProbe(
            "project lock namespace", manager_home / "locks" / "projects", entry=False
        ),
        _NamespaceProbe(
            "build lock namespace", manager_home / "locks" / "builds", entry=False
        ),
        _NamespaceProbe("journal state", journal_root, entry=False),
    ]

    def add_mutable_namespace(label: str, path: Path, *, entry: bool) -> None:
        probe = _NamespaceProbe(label, path, entry=entry)
        if _is_legacy_home_lock_breaker_namespace(home_parts, probe):
            # Deliberately the same path twice: a legacy stale-lock breaker has
            # to collide with itself so the pass below rejects it.
            namespaces.append(
                _NamespaceProbe(
                    "manager-home legacy lock namespace", path, entry=entry
                )
            )
        namespaces.append(probe)

    for index, target in enumerate(targets):
        prefix = f"{target.target_class}/{target.identifier}"
        entry = target.kind == "entry"
        expected_paths = {
            "live": Path(target.live_path),
            "backup": _sidecar(
                Path(target.live_path),
                transaction_id,
                index,
                "backup",
            ),
            "rollback": _sidecar(
                Path(target.live_path),
                transaction_id,
                index,
                "rollback",
            ),
        }
        if target.staged_path is not None:
            expected_paths["desired"] = _sidecar(
                Path(target.live_path),
                transaction_id,
                index,
                "desired",
            )
        for role, path in expected_paths.items():
            add_mutable_namespace(f"{prefix} {role}", path, entry=entry)
            if role != "live":
                add_mutable_namespace(
                    f"{prefix} {role} cleanup tomb",
                    _cleanup_tomb(path),
                    entry=entry,
                )

    error_type: type[TransactionError] = (
        TransactionCorruptionError if corruption else TransactionError
    )

    def overlap(left: _NamespaceProbe, right: _NamespaceProbe) -> TransactionError:
        return error_type(
            "transaction namespace overlap: "
            f"{left.label} ({left.path}) and "
            f"{right.label} ({right.path})"
        )

    # Two namespaces overlap when one names the other, when one contains the
    # other, or when two spellings reach one physical object. Asking that of
    # every pair costs the square of the namespace count; asking it of an index
    # costs the namespace count, and answers the same question. Path depth is
    # bounded, and st_dev with st_ino is exactly what samestat compares.
    by_parts: dict[tuple[str, ...], _NamespaceProbe] = {}
    for probe in namespaces:
        named = by_parts.get(probe.parts)
        if named is not None:
            raise overlap(named, probe)
        by_parts[probe.parts] = probe

    for probe in namespaces:
        parts = probe.parts
        for depth in range(1, len(parts)):
            container = by_parts.get(parts[:depth])
            if container is not None:
                raise overlap(container, probe)

    by_identity: dict[tuple[int, int], _NamespaceProbe] = {}
    for probe in namespaces:
        try:
            info = probe.identity()
        except OSError as exc:
            raise TransactionError(
                f"cannot validate physical transaction namespaces: {probe.path}"
            ) from exc
        if info is None:
            continue
        key = (info.st_dev, info.st_ino)
        aliased = by_identity.get(key)
        if aliased is not None:
            raise overlap(aliased, probe)
        by_identity[key] = probe


def _is_legacy_home_lock_breaker_namespace(
    home_parts: tuple[str, ...],
    probe: _NamespaceProbe,
) -> bool:
    path_parts = probe.parts
    return (
        len(path_parts) > len(home_parts)
        and path_parts[: len(home_parts)] == home_parts
        and path_parts[len(home_parts)].startswith(
            _normalize_namespace_component(".lock.stale-")
        )
    )


def _namespace_parts(path: Path, *, entry: bool) -> tuple[str, ...]:
    resolved = _canonical_target_path(
        path,
        kind="entry" if entry else "bytes",
        strict=False,
    )
    return tuple(_normalize_namespace_component(part) for part in resolved.parts)


def _normalize_namespace_component(value: str) -> str:
    if sys.platform == "darwin":
        return unicodedata.normalize("NFC", value).casefold()
    if os.name == "nt":
        return os.path.normcase(unicodedata.normalize("NFC", value))
    return value


def _utf8_key(value: str) -> bytes:
    return value.encode("utf-8", errors="strict")


def _validate_text(value: str, field: str) -> None:
    if not value or "\x00" in value:
        raise TransactionError(f"{field} is invalid")
    _utf8_key(value)


def _validate_digest(value: str, field: str) -> None:
    if value == ABSENT_DIGEST:
        return
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise TransactionError(f"{field} is invalid")


def _validate_generation_path(value: str | None) -> str | None:
    if value is None:
        return None
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or value in {"", "."}:
        raise TransactionError("generation path escapes or does not identify a file")
    return path.as_posix()


def _validate_recheck_payload(
    value: object, *, subject: str, corruption: bool
) -> None:
    """Validate one publication-recheck payload as opaque JSON-safe data.

    The engine interprets nothing beyond the shape: a dict carrying a
    string "kind" whose values round-trip through canonical JSON exactly.
    Floats are refused because NaN and infinities have no canonical JSON
    rendering. ``corruption`` selects the error type: caller faults raise
    TransactionError, journal faults raise TransactionCorruptionError.
    """

    error_type: type[TransactionError] = (
        TransactionCorruptionError if corruption else TransactionError
    )

    def check_text(text: str, *, path: str) -> None:
        try:
            _utf8_key(text)
        except UnicodeError as exc:
            raise error_type(
                f"publication recheck for {subject} is not valid Unicode at {path or 'root'}"
            ) from exc

    def check(node: object, *, path: str) -> None:
        if node is None or isinstance(node, (bool, int, str)):
            if isinstance(node, bool):
                return
            if isinstance(node, int) and not -(2**63) <= node <= 2**63 - 1:
                raise error_type(
                    f"publication recheck for {subject} has an out-of-range integer at {path}"
                )
            if isinstance(node, str):
                check_text(node, path=path)
            return
        if isinstance(node, list):
            for index, item in enumerate(node):
                check(item, path=f"{path}[{index}]")
            return
        if isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str):
                    raise error_type(
                        f"publication recheck for {subject} has a non-string key at {path}"
                    )
                check_text(key, path=path)
                check(item, path=f"{path}.{key}" if path else key)
            return
        raise error_type(
            f"publication recheck for {subject} is not JSON-safe at {path or 'root'}"
        )

    if not isinstance(value, dict):
        raise error_type(f"publication recheck for {subject} must be an object")
    kind = value.get("kind")
    if not isinstance(kind, str) or not kind:
        raise error_type(f"publication recheck for {subject} has no string kind")
    check(value, path="")


def _journal_bytes(journal: Journal) -> bytes:
    payload = asdict(journal)
    if journal.pending_rename_thaw is None:
        payload.pop("pending_rename_thaw", None)
    if not journal.detached_roots:
        payload.pop("detached_roots", None)
    return (
        json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        + b"\n"
    )


def _journal_from_dict(raw: object) -> Journal:
    base_fields = {
        "schema",
        "transaction_id",
        "project_identity",
        "phase",
        "ordered_target_classes",
        "generation_digests",
        "targets",
        "cleanup_sidecars",
    }
    if not isinstance(raw, dict) or set(raw) - {"detached_roots"} not in (
        base_fields,
        base_fields | {"pending_rename_thaw"},
    ):
        raise ValueError("journal fields are invalid")
    detached_roots = raw.get("detached_roots", [])
    if not isinstance(detached_roots, list) or not detached_roots and "detached_roots" in raw or not all(
        isinstance(value, str) for value in detached_roots
    ):
        raise ValueError("journal detached roots are invalid")
    pending_rename_thaw: RenameThawRecord | None = None
    if "pending_rename_thaw" in raw:
        thaw_raw = raw["pending_rename_thaw"]
        expected_thaw_fields = set(RenameThawRecord.__dataclass_fields__)
        if not isinstance(thaw_raw, dict) or set(thaw_raw) != expected_thaw_fields:
            raise ValueError("journal pending rename thaw fields are invalid")
        pending_rename_thaw = RenameThawRecord(**thaw_raw)
    targets_raw = raw["targets"]
    if not isinstance(targets_raw, list):
        raise TypeError("journal targets are invalid")
    targets: list[JournalTarget] = []
    expected_target_fields = set(JournalTarget.__dataclass_fields__)
    expected_staging_entry_fields = set(StagingTreeEntry.__dataclass_fields__)
    for value in targets_raw:
        if not isinstance(value, dict):
            raise ValueError("journal target fields are invalid")
        if set(value) != expected_target_fields:
            # Journals written before the publication-recheck extension carry
            # every field except it; they predate rechecked targets, so the
            # absent payload defaults to None. Any other shape still refuses.
            if set(value) != expected_target_fields - {"publication_recheck"}:
                raise ValueError("journal target fields are invalid")
            value = {**value, "publication_recheck": None}
        staging_entries_raw = value["staging_entries"]
        if not isinstance(staging_entries_raw, list):
            raise TypeError("journal staging entries are invalid")
        staging_entries: list[StagingTreeEntry] = []
        for entry in staging_entries_raw:
            if (
                not isinstance(entry, dict)
                or set(entry) != expected_staging_entry_fields
            ):
                raise ValueError("journal staging entry fields are invalid")
            staging_entries.append(StagingTreeEntry(**entry))
        target_value = dict(value)
        target_value["staging_entries"] = staging_entries
        targets.append(JournalTarget(**target_value))
    cleanup_raw = raw["cleanup_sidecars"]
    if not isinstance(cleanup_raw, list):
        raise TypeError("journal cleanup sidecars are invalid")
    cleanup_sidecars: list[JournalCleanupSidecar] = []
    expected_cleanup_fields = set(JournalCleanupSidecar.__dataclass_fields__)
    expected_entry_fields = set(CleanupTreeEntry.__dataclass_fields__)
    for value in cleanup_raw:
        if not isinstance(value, dict) or set(value) != expected_cleanup_fields:
            raise ValueError("journal cleanup sidecar fields are invalid")
        entries_raw = value["entries"]
        if not isinstance(entries_raw, list):
            raise TypeError("journal cleanup entries are invalid")
        entries: list[CleanupTreeEntry] = []
        for entry in entries_raw:
            if not isinstance(entry, dict) or set(entry) != expected_entry_fields:
                raise ValueError("journal cleanup entry fields are invalid")
            entries.append(CleanupTreeEntry(**entry))
        cleanup_sidecars.append(
            JournalCleanupSidecar(
                target_index=value["target_index"],
                role=value["role"],
                path=value["path"],
                tomb_path=value["tomb_path"],
                expected_digest=value["expected_digest"],
                entries=entries,
                state=value["state"],
                writable_index=value["writable_index"],
                writable_active=value["writable_active"],
            )
        )
    classes = raw["ordered_target_classes"]
    generations = raw["generation_digests"]
    if not isinstance(classes, list) or not all(
        isinstance(value, str) for value in classes
    ):
        raise ValueError("journal classes are invalid")
    if not isinstance(generations, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in generations.items()
    ):
        raise ValueError("journal generations are invalid")
    return Journal(
        schema=_require_str(raw["schema"]),
        transaction_id=_require_str(raw["transaction_id"]),
        project_identity=_require_str(raw["project_identity"]),
        phase=_require_phase(raw["phase"]),
        ordered_target_classes=classes,
        generation_digests=generations,
        targets=targets,
        cleanup_sidecars=cleanup_sidecars,
        pending_rename_thaw=pending_rename_thaw,
        detached_roots=detached_roots,
    )


def _require_str(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected string")
    return value


def _require_phase(value: object) -> Phase:
    if not isinstance(value, str) or value not in {
        "preparing",
        "prepared",
        "committing",
        "cleanup",
        "rolling_back",
    }:
        raise ValueError("expected phase")
    return cast(Phase, value)


def _clone_journal(journal: Journal) -> Journal:
    return _journal_from_dict(json.loads(_journal_bytes(journal)))
