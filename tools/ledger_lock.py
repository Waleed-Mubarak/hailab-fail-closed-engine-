from __future__ import annotations

import errno
import fcntl
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class LedgerLockError(RuntimeError):
    """Raised when exclusive file lock cannot be acquired deterministically."""


@contextmanager
def exclusive_ledger_lock(
    ledger_path: str | Path,
    *,
    timeout_sec: float = 2.0,
    poll_interval_sec: float = 0.02,
    lock_dir: str | Path | None = None,
) -> Iterator[Path]:
    """
    Acquire an exclusive advisory lock (flock) around ledger read/verify/append operations.

    Uses a dedicated sidecar lock file (.<ledger_name>.lock) so locking works cleanly
    without truncating or mutating the ledger itself. Fails closed by raising
    LedgerLockError if timeout is exceeded or unsafe symlinks are encountered.
    """
    target = Path(ledger_path)
    sidecar_parent = Path(lock_dir) if lock_dir is not None else target.parent

    if sidecar_parent.is_symlink():
        raise LedgerLockError(
            f"FAIL_CLOSED_LEDGER_LOCK_UNSAFE_DIR: symlink lock directory rejected ({sidecar_parent})"
        )

    try:
        sidecar_parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise LedgerLockError(
            f"FAIL_CLOSED_LEDGER_LOCK_DIR_ERROR: could not prepare lock dir {sidecar_parent}: {exc}"
        ) from exc

    if sidecar_parent.is_symlink():
        raise LedgerLockError(
            f"FAIL_CLOSED_LEDGER_LOCK_UNSAFE_DIR: symlink lock directory rejected ({sidecar_parent})"
        )

    lock_file = sidecar_parent / f".{target.name}.lock"

    if lock_file.is_symlink():
        raise LedgerLockError(
            f"FAIL_CLOSED_LEDGER_LOCK_UNSAFE_FILE: symlink lock file rejected ({lock_file})"
        )

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    open_flags = os.O_CREAT | os.O_RDWR | nofollow

    try:
        fd = os.open(str(lock_file), open_flags, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise LedgerLockError(
                f"FAIL_CLOSED_LEDGER_LOCK_UNSAFE_FILE: symlink rejected during open ({lock_file})"
            ) from exc
        raise LedgerLockError(
            f"FAIL_CLOSED_LEDGER_LOCK_OPEN_ERROR: could not open lock file {lock_file}: {exc}"
        ) from exc

    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    safe_poll = max(0.001, float(poll_interval_sec))

    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise LedgerLockError(
                        f"FAIL_CLOSED_LEDGER_LOCK_TIMEOUT: could not acquire lock for {target}"
                    )
                time.sleep(safe_poll)
            except OSError as exc:
                raise LedgerLockError(
                    f"FAIL_CLOSED_LEDGER_LOCK_FLOCK_ERROR: lock failed for {target}: {exc}"
                ) from exc

        yield target
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
