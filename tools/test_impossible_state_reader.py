import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.impossible_state_reader import (
    analyze_jsonl_file,
    analyze_ledger_pair,
    analyze_records,
)
from tools.mcp_fail_closed_gate import GENESIS_SEAL_HASH, compute_chained_seal_hash

REPO_ROOT = Path(__file__).resolve().parent.parent


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_valid_seal_record(
    *,
    seal_seq: int,
    prev_seal_hash: str,
    commitment_id: str,
    caller_id: str = "agent-01",
    execution_hmac: str = "a" * 64,
) -> dict:
    caller = {"caller_id": caller_id, "role": "monitor"}
    caller_hash = _sha256_text(_canonical_json(caller))
    rec = {
        "commitment_id": commitment_id,
        "commitment_seq": seal_seq,
        "commitment_hash": _sha256_text(commitment_id),
        "caller": caller,
        "caller_context_sha256": caller_hash,
        "tool_name": "check_service_status",
        "policy_sha256": "pol-sha-01",
        "session_calls": seal_seq + 1,
        "result": {"service": "fail-closed-engine", "state": "ACTIVE_GUARDED"},
        "execution_seal": {
            "args_sha256": _sha256_text('{"service":"fail-closed-engine"}'),
            "result_sha256": _sha256_text('{"service":"fail-closed-engine","state":"ACTIVE_GUARDED"}'),
            "execution_hmac_sha256": execution_hmac,
        },
        "seal_seq": seal_seq,
        "prev_seal_hash": prev_seal_hash,
    }
    rec["seal_hash"] = compute_chained_seal_hash(
        rec,
        prev_seal_hash=prev_seal_hash,
        seal_seq=seal_seq,
    )
    return rec


def _make_refusal_record(
    *,
    seq: int,
    prev_receipt_hash: str | None,
    caller_id: str = "agent-01",
) -> dict:
    caller = {"caller_id": caller_id, "role": "reader"}
    caller_hash = _sha256_text(_canonical_json(caller))
    payload = {
        "seq": seq,
        "receipt_type": "REFUSAL_RECEIPT",
        "zeroized": True,
        "tool_name": "read_repo_file",
        "arguments": {},
        "reasons": ["FORBIDDEN_PATTERN:.."],
        "prev_receipt_hash": prev_receipt_hash,
        "caller": caller,
        "caller_context_sha256": caller_hash,
    }
    payload["receipt_hash"] = _sha256_text(_canonical_json(payload))
    return payload


class TestImpossibleStateReader(unittest.TestCase):
    def test_consistent_chained_seal_stream_returns_consistent_verdict(self) -> None:
        r0 = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="commit-0",
        )
        r1 = _make_valid_seal_record(
            seal_seq=1,
            prev_seal_hash=r0["seal_hash"],
            commitment_id="commit-1",
        )
        report = analyze_records([r0, r1])
        self.assertEqual(report["verdict"], "CONSISTENT")
        self.assertEqual(report["anomalies_count"], 0)
        self.assertEqual(report["impossibility_score"], 0.0)

    def test_broken_seal_link_and_commitment_reuse_are_critical_contradictions(self) -> None:
        r0 = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="commit-shared",
        )
        r1 = _make_valid_seal_record(
            seal_seq=1,
            prev_seal_hash="0" * 64,
            commitment_id="commit-shared",
        )
        report = analyze_records([r0, r1])
        types = {a["type"] for a in report["anomalies"]}
        self.assertEqual(report["verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertIn("IMPOSSIBLE_SEAL_CHAIN_LINK", types)
        self.assertIn("IMPOSSIBLE_COMMITMENT_REUSE", types)

    def test_caller_context_hash_contradiction_is_flagged(self) -> None:
        r0 = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="commit-caller-1",
        )
        r0["caller_context_sha256"] = "f" * 64
        r0["seal_hash"] = compute_chained_seal_hash(
            r0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            seal_seq=0,
        )
        report = analyze_records([r0])
        types = {a["type"] for a in report["anomalies"]}
        self.assertEqual(report["verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertIn("CALLER_CONTEXT_HASH_CONTRADICTION", types)

    def test_refusal_streak_and_caller_churn_surface_anomalous_drift(self) -> None:
        records: list[dict] = []
        prev_hash: str | None = None
        for i in range(5):
            rec = _make_refusal_record(
                seq=i,
                prev_receipt_hash=prev_hash,
                caller_id=f"agent-{i}",
            )
            prev_hash = rec["receipt_hash"]
            records.append(rec)

        report = analyze_records(records)
        types = {a["type"] for a in report["anomalies"]}
        self.assertEqual(report["verdict"], "ANOMALOUS_DRIFT")
        self.assertIn("SUB_THRESHOLD_REFUSAL_STREAK_DRIFT", types)
        self.assertIn("CUMULATIVE_CALLER_CONTEXT_CHURN", types)
        self.assertGreater(report["drift_signals_count"], 0)
        self.assertEqual(report["contradictions_count"], 0)

    def test_cli_fail_on_contradiction_exits_with_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "contradictory.jsonl"
            r0 = _make_valid_seal_record(
                seal_seq=0,
                prev_seal_hash="wrong-genesis",
                commitment_id="c-cli-1",
            )
            bad_file.write_text(json.dumps(r0) + "\n", encoding="utf-8")

            env = os.environ.copy()
            env["PYTHONPATH"] = (
                f"{REPO_ROOT}{os.pathsep}{env['PYTHONPATH']}"
                if env.get("PYTHONPATH")
                else str(REPO_ROOT)
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "tools/impossible_state_reader.py",
                    str(bad_file),
                    "--json",
                    "--fail-on-contradiction",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "IMPOSSIBLE_CONTRADICTION")

    def test_malformed_jsonl_line_in_file_raises_anomaly_and_updates_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "mixed.jsonl"
            r0 = _make_valid_seal_record(
                seal_seq=0,
                prev_seal_hash=GENESIS_SEAL_HASH,
                commitment_id="c-mix-0",
            )
            log_file.write_text(
                json.dumps(r0) + "\n{BROKEN_JSON\n",
                encoding="utf-8",
            )
            report = analyze_jsonl_file(log_file)
            types = {a["type"] for a in report["anomalies"]}
            self.assertIn("MALFORMED_STREAM_LINE", types)
            self.assertNotEqual(report["verdict"], "CONSISTENT")

    def test_ledger_pair_detects_split_brain_fork_with_branch_attribution(self) -> None:
        base_a = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="commit-a-0",
            caller_id="relay-a",
        )
        base_b = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="commit-b-0",
            caller_id="relay-b",
        )
        fork_a = _make_valid_seal_record(
            seal_seq=1,
            prev_seal_hash=base_a["seal_hash"],
            commitment_id="commit-a-1",
            caller_id="relay-a",
            execution_hmac="1" * 64,
        )
        fork_b = _make_valid_seal_record(
            seal_seq=1,
            prev_seal_hash=base_a["seal_hash"],
            commitment_id="commit-b-1",
            caller_id="relay-b",
            execution_hmac="2" * 64,
        )

        report = analyze_ledger_pair([base_a, fork_a], [base_b, fork_b])
        self.assertEqual(report["branch_a_verdict"], "CONSISTENT")
        self.assertEqual(report["branch_b_verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertEqual(report["cross_branch_verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertEqual(report["pair_verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertTrue(
            any(
                a.get("type") == "SPLIT_BRAIN_SEAL_FORK" and a.get("branch") == "CROSS"
                for a in report["anomalies"]
            )
        )

    def test_ledger_pair_detects_cross_branch_commitment_reuse(self) -> None:
        a0 = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="shared-commit-x",
            caller_id="relay-a",
        )
        b0 = _make_valid_seal_record(
            seal_seq=0,
            prev_seal_hash=GENESIS_SEAL_HASH,
            commitment_id="shared-commit-x",
            caller_id="relay-b",
        )

        report = analyze_ledger_pair([a0], [b0])
        self.assertEqual(report["cross_branch_verdict"], "IMPOSSIBLE_CONTRADICTION")
        self.assertTrue(
            any(
                a.get("type") == "IMPOSSIBLE_COMMITMENT_REUSE" and a.get("branch") == "CROSS"
                for a in report["anomalies"]
            )
        )


if __name__ == "__main__":
    unittest.main()
