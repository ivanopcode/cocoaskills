"""Lock-free recovery checks against publications in flight in another process.

``check_recovery_for_plan`` runs without the home lock, so a journal it sees
may belong to a publication another process is committing right now. Such a
journal disappears within moments; an abandoned one stays and still needs
recovery.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from csk import transactions

_JOURNAL_ID = "environment-0123456789abcdef0123456789abcdef"


def _journal(home: Path) -> Path:
    root = home / "state" / "transactions" / "v1"
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{_JOURNAL_ID}.json"
    path.write_text("{}", encoding="utf-8")
    return path


# Claim: a journal that disappears within the settle window is a publication in
# flight elsewhere, so the lock-free check lets the caller continue.
def test_journal_removed_within_the_window_is_not_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transactions, "RECOVERY_CHECK_SETTLE_SECONDS", 5.0)
    journal = _journal(tmp_path)
    timer = threading.Timer(0.2, journal.unlink)
    timer.start()
    try:
        transactions.TransactionEngine(tmp_path).check_recovery_for_plan()
    finally:
        timer.join()
    assert not journal.exists()


# Claim: a journal that stays past the window is abandoned; the check still
# refuses with transaction_recovery_required, and only after the window.
def test_journal_that_stays_is_reported_after_the_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transactions, "RECOVERY_CHECK_SETTLE_SECONDS", 0.3)
    _journal(tmp_path)
    started = time.monotonic()
    with pytest.raises(transactions.TransactionError, match=f"^transaction_recovery_required.*{_JOURNAL_ID}"):
        transactions.TransactionEngine(tmp_path).check_recovery_for_plan()
    assert time.monotonic() - started >= 0.3


# Claim: with no settle window, as require_recovered uses under the caller's
# own home lock, the refusal comes at once.
def test_zero_window_refuses_at_once(tmp_path: Path) -> None:
    _journal(tmp_path)
    started = time.monotonic()
    with pytest.raises(transactions.TransactionError, match="^transaction_recovery_required"):
        transactions.TransactionEngine(tmp_path)._refuse_pending(settle_seconds=0.0)
    assert time.monotonic() - started < 0.25


# Claim: a journal directory that changes while its names are read means a
# publication is finishing; within the window the check reads again instead of
# failing, and with no window the change still surfaces.
def test_directory_change_during_a_scan_is_retried_within_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers: list[BaseException | None] = [transactions.TransactionStateChangedError("changed"), None]

    def first_pending(self: transactions.TransactionEngine) -> str | None:
        answer = answers.pop(0)
        if answer is not None:
            raise answer
        return None

    monkeypatch.setattr(transactions.TransactionEngine, "first_pending_transaction", first_pending)
    transactions.TransactionEngine(tmp_path).check_recovery_for_plan()
    assert answers == []

    answers[:] = [transactions.TransactionStateChangedError("changed")]
    with pytest.raises(transactions.TransactionStateChangedError):
        transactions.TransactionEngine(tmp_path)._refuse_pending(settle_seconds=0.0)
