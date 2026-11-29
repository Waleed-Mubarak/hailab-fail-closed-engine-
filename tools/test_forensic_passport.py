from __future__ import annotations

import copy
import hashlib
import hmac
import tempfile
import unittest
from pathlib import Path

from tools.forensic_passport import (
    CERTIFIED_BASELINE,
    _canonical_bytes,
    _sha256_bytes,
    build_forensic_passport,
    export_passport,
    inspect_frozen_baseline,
    verify_forensic_passport,
)


def _create_certified_repo(tmp_path: Path) -> Path:
    for meta in CERTIFIED_BASELINE.values():
        target = tmp_path / meta["file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"placeholder")
    return tmp_path


def _sample_records() -> list[dict]:
    h1 = hashlib.sha256(b"rec-0").hexdigest()
    h2 = hashlib.sha256(b"rec-1").hexdigest()
    return [
        {
            "seq": 0,
            "receipt_type": "ZEROIZATION_RECEIPT",
            "zeroized": True,
            "prev_receipt_hash": None,
            "receipt_hash": h1,
        },
        {
            "seq": 1,
            "receipt_type": "REFUSAL_RECEIPT",
            "zeroized": True,
            "prev_receipt_hash": h1,
            "receipt_hash": h2,
        },
    ]


class TestForensicPassport(unittest.TestCase):
    def test_valid_passport_with_witness_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_certified_repo(Path(tmp))
            key = b"super-secret-witness-key-32b!!"
            doc = build_forensic_passport(
                repo_root=repo,
                ephemeral_payload={"records": _sample_records()},
                witness_key=key,
            )
            for scope_key in ("scope_a", "scope_b"):
                doc["passport"]["certified_baseline"][scope_key]["matched"] = True

            digest = _sha256_bytes(_canonical_bytes(doc["passport"]))
            doc["seal"]["passport_sha256"] = digest
            doc["seal"]["witness_mac_sha256"] = hmac.new(
                key, digest.encode("ascii"), hashlib.sha256
            ).hexdigest()

            report = verify_forensic_passport(doc, witness_key=key)
            self.assertTrue(report.valid, report.errors)
            self.assertTrue(all(report.checks.values()))

    def test_missing_witness_key_on_signed_passport_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": _sample_records()},
                witness_key=b"witness-key",
            )
            report = verify_forensic_passport(
                doc,
                witness_key=None,
                require_frozen_baseline=False,
            )
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["witness_mac_valid"])
            self.assertIn("WITNESS_KEY_REQUIRED_FOR_SIGNED_PASSPORT", report.errors)

    def test_wrong_witness_key_fails_mac_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": _sample_records()},
                witness_key=b"correct-key",
            )
            report = verify_forensic_passport(
                doc,
                witness_key=b"wrong-key",
                require_frozen_baseline=False,
            )
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["witness_mac_valid"])
            self.assertIn("WITNESS_MAC_MISMATCH", report.errors)

    def test_tampered_body_detected_by_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": _sample_records()},
            )
            tampered = copy.deepcopy(doc)
            tampered["passport"]["verification_summary"]["tampered"] = True

            report = verify_forensic_passport(tampered, require_frozen_baseline=False)
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["seal_digest_valid"])
            self.assertIn("PASSPORT_SEAL_DIGEST_MISMATCH", report.errors)

    def test_tampered_baseline_matched_flag_fails_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": _sample_records()},
            )
            tampered = copy.deepcopy(doc)
            tampered["passport"]["certified_baseline"]["scope_a"]["matched"] = True

            report = verify_forensic_passport(tampered, require_frozen_baseline=True)
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["seal_digest_valid"])
            self.assertIn("PASSPORT_SEAL_DIGEST_MISMATCH", report.errors)

    def test_broken_hash_chain_and_seq_mismatch_fail(self) -> None:
        bad_records = _sample_records()
        bad_records[1]["seq"] = 5
        bad_records[1]["prev_receipt_hash"] = "0" * 64

        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": bad_records},
            )
            report = verify_forensic_passport(doc, require_frozen_baseline=False)
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["refusal_chain_valid"])

    def test_refusal_before_zeroization_fails(self) -> None:
        h0 = hashlib.sha256(b"premature-refusal").hexdigest()
        records = [
            {
                "seq": 0,
                "receipt_type": "REFUSAL_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": None,
                "receipt_hash": h0,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": records},
            )
            report = verify_forensic_passport(doc, require_frozen_baseline=False)
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["refusal_chain_valid"])
            self.assertIn("REFUSAL_BEFORE_ZEROIZATION_AT_0", report.errors)

    def test_hash_drift_and_live_repo_check_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_certified_repo(Path(tmp))
            status = inspect_frozen_baseline(repo)
            self.assertEqual(status["scope_a"]["status"], "HASH_DRIFT_DETECTED")
            self.assertEqual(status["scope_b"]["status"], "HASH_DRIFT_DETECTED")

            doc = build_forensic_passport(
                repo_root=repo,
                ephemeral_payload={"records": _sample_records()},
            )
            report = verify_forensic_passport(
                doc,
                require_frozen_baseline=True,
                live_repo_root=repo,
            )
            self.assertFalse(report.valid)
            self.assertFalse(report.checks["frozen_baseline_valid"])
            self.assertIn("LIVE_REPO_BASELINE_DRIFT_OR_MISSING", report.errors)
            self.assertIn("FROZEN_BASELINE_UNVERIFIED_OR_DRIFTED", report.errors)

    def test_inspect_frozen_baseline_reports_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status = inspect_frozen_baseline(Path(tmp))
            self.assertEqual(status["scope_a"]["status"], "MISSING_FILE")
            self.assertEqual(status["scope_b"]["status"], "MISSING_FILE")

    def test_export_and_reload_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "passport.json"
            doc = build_forensic_passport(
                repo_root=Path(tmp),
                ephemeral_payload={"records": _sample_records()},
            )
            export_passport(out_path, doc)
            self.assertTrue(out_path.exists())
            self.assertIn("hailab.forensic_passport.v1", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

