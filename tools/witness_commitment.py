#!/usr/bin/env python3
"""
Pre-Execution Witness Commitment for Fail-Closed MCP Tool Execution.
Issues a monotonic, HMAC-SHA256-sealed commitment bound to tool name, canonical
arguments digest, policy digest, session call index, and hash chain before a
tool handler is invoked.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import uuid
from dataclasses import dataclass
from typing import Any


class WitnessCommitmentError(RuntimeError):
    """Raised when a pre-execution witness commitment cannot be created or verified."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_arguments_sha256(arguments: dict[str, Any]) -> str:
    return _sha256_hex(_canonical_json(arguments))


@dataclass(frozen=True)
class WitnessCommitment:
    seq: int
    commitment_id: str
    tool_name: str
    arguments_sha256: str
    policy_sha256: str | None
    session_calls: int
    prev_commitment_hash: str | None
    commitment_hash: str
    witness_mac: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "commitment_id": self.commitment_id,
            "tool_name": self.tool_name,
            "arguments_sha256": self.arguments_sha256,
            "policy_sha256": self.policy_sha256,
            "session_calls": self.session_calls,
            "prev_commitment_hash": self.prev_commitment_hash,
            "commitment_hash": self.commitment_hash,
            "witness_mac": self.witness_mac,
        }


class WitnessCommitmentLedger:
    """In-session monotonic chain of signed pre-execution commitments."""

    def __init__(self, witness_key: bytes) -> None:
        if not isinstance(witness_key, (bytes, bytearray)) or len(witness_key) < 16:
            raise WitnessCommitmentError(
                "FAIL_CLOSED_INVALID_WITNESS_KEY",
                "Witness key must be at least 16 bytes",
            )
        self._witness_key = bytes(witness_key)
        self._lock = threading.Lock()
        self._commitments: list[WitnessCommitment] = []
        self._seen_ids: set[str] = set()
        self._consumed_ids: set[str] = set()

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._commitments)

    @property
    def last_hash(self) -> str | None:
        with self._lock:
            if not self._commitments:
                return None
            return self._commitments[-1].commitment_hash

    def _sign_payload(self, payload: dict[str, Any]) -> tuple[str, str]:
        canonical = _canonical_json(payload)
        commitment_hash = _sha256_hex(canonical)
        mac = hmac.new(
            self._witness_key,
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return commitment_hash, mac

    def issue_commitment(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        policy_sha256: str | None,
        session_calls: int,
        commitment_id: str | None = None,
    ) -> WitnessCommitment:
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise WitnessCommitmentError("FAIL_CLOSED_INVALID_TOOL_NAME", "Tool name is required")
        if not isinstance(arguments, dict):
            raise WitnessCommitmentError("FAIL_CLOSED_INVALID_ARGUMENTS", "Arguments must be a dict")
        if isinstance(session_calls, bool) or not isinstance(session_calls, int) or session_calls < 1:
            raise WitnessCommitmentError("FAIL_CLOSED_INVALID_SESSION_CALLS", "Invalid session_calls counter")

        with self._lock:
            cid = commitment_id if commitment_id is not None else str(uuid.uuid4())
            if not isinstance(cid, str) or not cid.strip():
                raise WitnessCommitmentError("FAIL_CLOSED_INVALID_COMMITMENT_ID", "Commitment ID cannot be empty")
            if cid in self._seen_ids:
                raise WitnessCommitmentError("FAIL_CLOSED_DUPLICATE_COMMITMENT_ID", f"Duplicate commitment ID: {cid}")

            seq = len(self._commitments)
            prev_hash = None if not self._commitments else self._commitments[-1].commitment_hash
            args_digest = compute_arguments_sha256(arguments)

            payload: dict[str, Any] = {
                "seq": seq,
                "commitment_id": cid,
                "tool_name": tool_name,
                "arguments_sha256": args_digest,
                "policy_sha256": policy_sha256,
                "session_calls": session_calls,
                "prev_commitment_hash": prev_hash,
            }
            commitment_hash, witness_mac = self._sign_payload(payload)

            record = WitnessCommitment(
                seq=seq,
                commitment_id=cid,
                tool_name=tool_name,
                arguments_sha256=args_digest,
                policy_sha256=policy_sha256,
                session_calls=session_calls,
                prev_commitment_hash=prev_hash,
                commitment_hash=commitment_hash,
                witness_mac=witness_mac,
            )
            self._commitments.append(record)
            self._seen_ids.add(cid)
            return record

    def verify_and_consume(
        self,
        commitment: WitnessCommitment,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        policy_sha256: str | None,
        session_calls: int,
    ) -> None:
        """
        Verifies cryptographic integrity, chain continuity, and exact argument/policy
        binding right before tool execution, then consumes the commitment once.
        """
        if not isinstance(commitment, WitnessCommitment):
            raise WitnessCommitmentError("FAIL_CLOSED_MISSING_COMMITMENT", "Commitment object missing")

        with self._lock:
            if commitment.commitment_id in self._consumed_ids:
                raise WitnessCommitmentError(
                    "FAIL_CLOSED_COMMITMENT_REPLAY",
                    f"Commitment already consumed: {commitment.commitment_id}",
                )

            if commitment.seq < 0 or commitment.seq >= len(self._commitments):
                raise WitnessCommitmentError(
                    "FAIL_CLOSED_COMMITMENT_SEQ_OUT_OF_RANGE",
                    f"Invalid commitment seq: {commitment.seq}",
                )

            expected_record = self._commitments[commitment.seq]
            if expected_record != commitment:
                raise WitnessCommitmentError(
                    "FAIL_CLOSED_COMMITMENT_MISMATCH",
                    "Commitment does not match recorded ledger entry",
                )

            expected_prev = None if commitment.seq == 0 else self._commitments[commitment.seq - 1].commitment_hash
            if commitment.prev_commitment_hash != expected_prev:
                raise WitnessCommitmentError(
                    "FAIL_CLOSED_COMMITMENT_CHAIN_BROKEN",
                    "Commitment previous hash mismatch",
                )

            payload: dict[str, Any] = {
                "seq": commitment.seq,
                "commitment_id": commitment.commitment_id,
                "tool_name": commitment.tool_name,
                "arguments_sha256": commitment.arguments_sha256,
                "policy_sha256": commitment.policy_sha256,
                "session_calls": commitment.session_calls,
                "prev_commitment_hash": commitment.prev_commitment_hash,
            }
            expected_hash, expected_mac = self._sign_payload(payload)
            if not hmac.compare_digest(commitment.commitment_hash, expected_hash):
                raise WitnessCommitmentError("FAIL_CLOSED_COMMITMENT_HASH_TAMPERED", "Commitment hash invalid")
            if not hmac.compare_digest(commitment.witness_mac, expected_mac):
                raise WitnessCommitmentError("FAIL_CLOSED_WITNESS_MAC_INVALID", "Witness MAC verification failed")

            live_args_digest = compute_arguments_sha256(arguments)
            if commitment.tool_name != tool_name:
                raise WitnessCommitmentError("FAIL_CLOSED_TOOL_DRIFT", "Tool changed after commitment")
            if not hmac.compare_digest(commitment.arguments_sha256, live_args_digest):
                raise WitnessCommitmentError("FAIL_CLOSED_ARGUMENTS_DRIFT_TOCTOU", "Arguments mutated before execution")
            if commitment.policy_sha256 != policy_sha256:
                raise WitnessCommitmentError("FAIL_CLOSED_POLICY_DRIFT", "Policy digest changed after commitment")
            if commitment.session_calls != session_calls:
                raise WitnessCommitmentError("FAIL_CLOSED_SESSION_CALL_DRIFT", "Session call index mismatch")

            self._consumed_ids.add(commitment.commitment_id)
