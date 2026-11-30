from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.baseline_attestation import (
    SCHEMA_VERSION,
    build_baseline_attestation,
    export_attestation,
    main as attestation_main,
    verify_baseline_attestation,
)
from tools.forensic_passport import (
    CERTIFIED_BASELINE,
    _canonical_bytes,
    _sha256_bytes,
)


def _build_unmatched_mock_repo(tmp_path: Path) -> Path:
    """ينشئ ملفات مؤقتة غير مطابقة لبصمات SHA-256 المعتمدة داخل مجلد مؤقت فقط."""
    for meta in CERTIFIED_BASELINE.values():
        target = tmp_path / str(meta["file"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"placeholder_unmatched_content")
    return tmp_path


def _build_signed_matched_attestation(repo_root: Path, witness_key: bytes) -> dict:
    """يبني شهادة مطابقة لبصمات الأساس المجمّد ويعيد حساب ختمها وتوقيعها في الذاكرة."""
    doc = build_baseline_attestation(
        repo_root=repo_root,
        witness_key=witness_key,
        notes="deterministic matched attestation test",
    )
    body = doc["attestation"]
    for scope_key, meta in CERTIFIED_BASELINE.items():
        expected_sha256 = str(meta["sha256"]).lower()
        body["scopes"][scope_key]["actual_sha256"] = expected_sha256
        body["scopes"][scope_key]["present_on_disk"] = True
        body["scopes"][scope_key]["matched"] = True
    body["all_scopes_matched"] = True

    digest = _sha256_bytes(_canonical_bytes(body))
    mac = hmac.new(witness_key, digest.encode("ascii"), hashlib.sha256).hexdigest()
    doc["seal"]["attestation_sha256"] = digest
    doc["seal"]["witness_signed"] = True
    doc["seal"]["witness_mac_sha256"] = mac
    return doc


class TestBaselineAttestation(unittest.TestCase):
    def test_unmatched_mock_repo_and_verification_fail_closed(self) -> None:
        key = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = _build_unmatched_mock_repo(Path(tmp))
            doc = build_baseline_attestation(
                repo_root=repo_dir,
                witness_key=key,
                notes="isolated test",
            )
            self.assertEqual(doc["attestation"]["schema_version"], SCHEMA_VERSION)
            self.assertFalse(doc["attestation"]["all_scopes_matched"])
            self.assertTrue(doc["seal"]["witness_signed"])

            res = verify_baseline_attestation(
                doc,
                witness_key=key,
                require_witness_signature=True,
                require_all_matched=True,
                live_repo_root=repo_dir,
            )
            self.assertFalse(res.valid)
            self.assertFalse(res.checks["baseline_matched"])
            self.assertFalse(res.checks["live_repo_valid"])

    def test_forged_digest_and_wrong_witness_key_fail(self) -> None:
        key = os.urandom(32)
        wrong_key = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_baseline_attestation(repo_root=Path(tmp), witness_key=key)

            tampered_body = copy.deepcopy(doc)
            tampered_body["attestation"]["notes"] = "tampered after signing"
            res_digest = verify_baseline_attestation(
                tampered_body,
                witness_key=key,
                require_all_matched=False,
            )
            self.assertFalse(res_digest.valid)
            self.assertFalse(res_digest.checks["digest_valid"])
            self.assertIn("ATTESTATION_DIGEST_MISMATCH", res_digest.errors)

            res_wrong_key = verify_baseline_attestation(
                doc,
                witness_key=wrong_key,
                require_all_matched=False,
            )
            self.assertFalse(res_wrong_key.valid)
            self.assertFalse(res_wrong_key.checks["witness_mac_valid"])
            self.assertIn("WITNESS_MAC_MISMATCH", res_wrong_key.errors)

    def test_missing_witness_key_on_signed_attestation_fails(self) -> None:
        key = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            doc = build_baseline_attestation(repo_root=Path(tmp), witness_key=key)
            res = verify_baseline_attestation(
                doc,
                witness_key=None,
                require_all_matched=False,
            )
            self.assertFalse(res.valid)
            self.assertFalse(res.checks["witness_mac_valid"])
            self.assertIn("MISSING_WITNESS_KEY_FOR_SIGNED_ATTESTATION", res.errors)

    def test_export_and_cli_roundtrip(self) -> None:
        key = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_file = tmp_path / "attestation.json"
            doc = build_baseline_attestation(repo_root=tmp_path, witness_key=key)
            export_attestation(out_file, doc)
            self.assertTrue(out_file.is_file())

            with patch.dict(os.environ, {"WITNESS_KEY_HEX": key.hex()}, clear=False):
                exit_code = attestation_main(["verify", str(out_file)])

            self.assertEqual(exit_code, 2)

            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["seal"]["attestation_sha256"], doc["seal"]["attestation_sha256"])
            self.assertEqual(
                len(loaded["seal"]["witness_mac_sha256"]),
                len(hashlib.sha256(b"").hexdigest()),
            )

    def test_matched_baseline_passes_verification_and_cli_zero_exit(self) -> None:
        key = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_file = tmp_path / "valid_attestation.json"
            matched_doc = _build_signed_matched_attestation(tmp_path, key)
            export_attestation(out_file, matched_doc)

            res = verify_baseline_attestation(
                matched_doc,
                witness_key=key,
                require_witness_signature=True,
                require_all_matched=True,
                live_repo_root=None,
            )
            self.assertTrue(res.valid)
            self.assertEqual(res.errors, [])
            self.assertTrue(all(res.checks.values()))

            with patch.dict(os.environ, {"WITNESS_KEY_HEX": key.hex()}, clear=False):
                verify_code = attestation_main(
                    [
                        "verify",
                        str(out_file),
                        "--require-signature",
                    ]
                )

            self.assertEqual(verify_code, 0)


if __name__ == "__main__":
    unittest.main()

