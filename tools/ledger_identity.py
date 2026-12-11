from __future__ import annotations

import errno
import hashlib
import json
import os
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


class LedgerIdentityError(RuntimeError):
    """Raised when ledger file identity or monotonic watermark invariants fail."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _compute_state_digest(seq: int, receipt_hash: str, dev: int, ino: int) -> str:
    payload = f"{seq}:{receipt_hash}:{dev}:{ino}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _identity_from_nofollow_path(path: Path) -> FileIdentity:
    p = Path(path)
    parent = p.parent
    try:
        parent_st = os.lstat(parent)
    except OSError as exc:
        raise LedgerIdentityError(
            "FAIL_CLOSED_UNSAFE_LEDGER_DIR",
            f"Cannot stat directory {parent}: {exc}",
        ) from exc

    if os.path.islink(parent) or not os.path.isdir(parent):
        raise LedgerIdentityError(
            "FAIL_CLOSED_UNSAFE_LEDGER_DIR",
            f"Unsafe directory: {parent}",
        )

    _ = parent_st
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except FileNotFoundError as exc:
        raise LedgerIdentityError(
            "FAIL_CLOSED_LEDGER_MISSING",
            f"Ledger missing: {p}",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerIdentityError(
                "FAIL_CLOSED_UNSAFE_LEDGER_FILE",
                f"Symlink ledger rejected: {p}",
            ) from exc
        raise LedgerIdentityError(
            "FAIL_CLOSED_LEDGER_OPEN_ERROR",
            f"Cannot open ledger {p}: {exc}",
        ) from exc

    try:
        return FileIdentity.from_fd(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class FileIdentity:
    dev: int
    ino: int

    @classmethod
    def from_fd(cls, fd: int) -> "FileIdentity":
        st = os.fstat(fd)
        return cls(dev=int(st.st_dev), ino=int(st.st_ino))

    @classmethod
    def from_path_nofollow(cls, path: Path) -> "FileIdentity":
        return _identity_from_nofollow_path(path)


class MonotonicLedgerGuard:
    """Enforces device+inode pinning and monotonic high-watermark sequence checks."""

    def __init__(self, ledger_path: Path, watermark_path: Optional[Path] = None) -> None:
        self.ledger_path = Path(ledger_path)
        self.watermark_path = (
            Path(watermark_path)
            if watermark_path is not None
            else self._default_watermark_path(self.ledger_path)
        )
        self.pinned_identity: Optional[FileIdentity] = None
        self.high_watermark_seq: int = 0
        self.last_receipt_hash: str = ""

    @staticmethod
    def _default_watermark_path(ledger_path: Path) -> Path:
        return ledger_path.parent / f".{ledger_path.name}.watermark.json"

    def _read_persisted_watermark(self) -> tuple[int, str, Optional[FileIdentity]]:
        try:
            os.lstat(self.watermark_path)
        except FileNotFoundError:
            return 0, "", None
        except OSError as exc:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                f"Cannot stat watermark file {self.watermark_path}: {exc}",
            ) from exc

        if os.path.islink(self.watermark_path):
            raise LedgerIdentityError(
                "FAIL_CLOSED_UNSAFE_WATERMARK_FILE",
                f"Symlink watermark rejected: {self.watermark_path}",
            )

        try:
            raw = self.watermark_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                f"Failed to parse watermark state: {exc}",
            ) from exc

        if not isinstance(data, dict):
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                "Watermark payload must be a JSON object",
            )

        seq = data.get("high_watermark_seq", 0)
        last_hash = data.get("last_receipt_hash", "")
        dev = data.get("pinned_dev")
        ino = data.get("pinned_ino")
        state_digest = data.get("state_digest")

        if not _is_strict_int(seq) or seq < 0:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                "Invalid watermark sequence",
            )

        if not isinstance(last_hash, str):
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                "Invalid watermark receipt hash type",
            )

        ident: Optional[FileIdentity] = None
        if dev is not None or ino is not None:
            if not (_is_strict_int(dev) and _is_strict_int(ino)):
                raise LedgerIdentityError(
                    "FAIL_CLOSED_WATERMARK_CORRUPTED",
                    "Invalid watermark device/inode",
                )
            ident = FileIdentity(dev=dev, ino=ino)

        if ident is not None and isinstance(state_digest, str) and state_digest:
            expected_digest = _compute_state_digest(seq, last_hash, ident.dev, ident.ino)
            if state_digest != expected_digest:
                raise LedgerIdentityError(
                    "FAIL_CLOSED_WATERMARK_DIGEST_MISMATCH",
                    "Watermark state digest does not match persisted fields",
                )
        elif ident is not None:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                "Missing watermark state_digest",
            )

        return seq, last_hash, ident

    def _write_persisted_watermark(
        self,
        seq: int,
        receipt_hash: str,
        identity: FileIdentity,
    ) -> None:
        if not _is_strict_int(seq) or seq < 0:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                "Invalid sequence for watermark write",
            )

        parent = self.watermark_path.parent
        try:
            os.lstat(parent)
            if os.path.islink(parent) or not os.path.isdir(parent):
                raise LedgerIdentityError(
                    "FAIL_CLOSED_UNSAFE_WATERMARK_DIR",
                    f"Unsafe watermark dir: {parent}",
                )
        except FileNotFoundError:
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise LedgerIdentityError(
                    "FAIL_CLOSED_UNSAFE_WATERMARK_DIR",
                    f"Could not create watermark dir {parent}: {exc}",
                ) from exc
            if os.path.islink(parent) or not os.path.isdir(parent):
                raise LedgerIdentityError(
                    "FAIL_CLOSED_UNSAFE_WATERMARK_DIR",
                    f"Unsafe watermark dir: {parent}",
                )
        except OSError as exc:
            raise LedgerIdentityError(
                "FAIL_CLOSED_UNSAFE_WATERMARK_DIR",
                f"Cannot stat watermark dir {parent}: {exc}",
            ) from exc

        try:
            os.lstat(self.watermark_path)
            if os.path.islink(self.watermark_path):
                raise LedgerIdentityError(
                    "FAIL_CLOSED_UNSAFE_WATERMARK_FILE",
                    f"Symlink watermark rejected: {self.watermark_path}",
                )
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_CORRUPTED",
                f"Cannot stat watermark file {self.watermark_path}: {exc}",
            ) from exc

        nonce = uuid.uuid4().hex[:8]
        tmp_path = parent / f".{self.watermark_path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{nonce}"
        payload = {
            "high_watermark_seq": seq,
            "last_receipt_hash": receipt_hash,
            "pinned_dev": identity.dev,
            "pinned_ino": identity.ino,
            "state_digest": _compute_state_digest(seq, receipt_hash, identity.dev, identity.ino),
        }

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(tmp_path, flags, 0o600)
            try:
                encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
                view = memoryview(encoded)
                total_written = 0
                while total_written < len(view):
                    written = os.write(fd, view[total_written:])
                    if written <= 0:
                        raise OSError(errno.EIO, "Short write on watermark temp file")
                    total_written += written
                os.fsync(fd)
            finally:
                os.close(fd)

            os.replace(tmp_path, self.watermark_path)
            os.chmod(self.watermark_path, 0o600)
        except LedgerIdentityError:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            if exc.errno == errno.ELOOP:
                raise LedgerIdentityError(
                    "FAIL_CLOSED_UNSAFE_WATERMARK_FILE",
                    f"Symlink rejected during watermark write: {self.watermark_path}",
                ) from exc
            raise LedgerIdentityError(
                "FAIL_CLOSED_WATERMARK_WRITE_ERROR",
                f"Failed to persist watermark state: {exc}",
            ) from exc

    def verify_and_pin(
        self,
        ledger_fd: Optional[int] = None,
        observed_seq: int = 0,
        observed_hash: str = "",
        strict_step: bool = False,
    ) -> None:
        """Call while holding exclusive_ledger_lock."""
        if not _is_strict_int(observed_seq) or observed_seq < 0:
            raise LedgerIdentityError(
                "FAIL_CLOSED_INVALID_SEQ",
                "Observed sequence must be a non-negative int",
            )

        if ledger_fd is not None:
            current_id = FileIdentity.from_fd(ledger_fd)
            try:
                path_id = _identity_from_nofollow_path(self.ledger_path)
                if current_id != path_id:
                    raise LedgerIdentityError(
                        "FAIL_CLOSED_LEDGER_SWAP_DETECTED",
                        f"Open fd identity {current_id} != path identity {path_id}",
                    )
            except LedgerIdentityError as exc:
                if exc.code == "FAIL_CLOSED_LEDGER_MISSING" and self.pinned_identity is None:
                    pass
                else:
                    raise
        else:
            current_id = _identity_from_nofollow_path(self.ledger_path)

        persisted_seq, persisted_hash, persisted_id = self._read_persisted_watermark()

        if self.pinned_identity is not None and current_id != self.pinned_identity:
            raise LedgerIdentityError(
                "FAIL_CLOSED_LEDGER_INODE_CHANGED",
                f"Ledger identity changed from {self.pinned_identity} to {current_id}",
            )

        if persisted_id is not None and current_id != persisted_id:
            raise LedgerIdentityError(
                "FAIL_CLOSED_LEDGER_SWAP_DETECTED",
                f"Ledger identity {current_id} does not match watermarked identity {persisted_id}",
            )

        effective_watermark = max(self.high_watermark_seq, persisted_seq)

        if observed_seq < effective_watermark:
            raise LedgerIdentityError(
                "FAIL_CLOSED_LEDGER_ROLLBACK_DETECTED",
                f"Observed seq {observed_seq} is below monotonic watermark {effective_watermark}",
            )

        if strict_step and observed_seq != effective_watermark + 1:
            raise LedgerIdentityError(
                "FAIL_CLOSED_LEDGER_SEQ_GAP",
                f"Expected next seq {effective_watermark + 1}, got {observed_seq}",
            )

        if (
            effective_watermark > 0
            and observed_seq == effective_watermark
            and persisted_hash
            and observed_hash
            and observed_hash != persisted_hash
        ):
            raise LedgerIdentityError(
                "FAIL_CLOSED_LEDGER_HASH_MISMATCH",
                "Observed tip hash does not match watermarked receipt hash",
            )

        self.pinned_identity = current_id
        self.high_watermark_seq = max(effective_watermark, observed_seq)
        if observed_hash:
            self.last_receipt_hash = observed_hash

    def advance_watermark(
        self,
        new_seq: int,
        new_receipt_hash: str,
        ledger_fd: Optional[int] = None,
        strict_step: bool = False,
    ) -> None:
        """Advance monotonic watermark after a verified append under exclusive_ledger_lock."""
        self.verify_and_pin(
            ledger_fd=ledger_fd,
            observed_seq=new_seq,
            observed_hash=new_receipt_hash,
            strict_step=strict_step,
        )
        assert self.pinned_identity is not None
        self.high_watermark_seq = new_seq
        self.last_receipt_hash = new_receipt_hash
        self._write_persisted_watermark(new_seq, new_receipt_hash, self.pinned_identity)
