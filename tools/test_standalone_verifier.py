import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools import standalone_verifier as sv


def _canon_hash(obj: dict) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _make_receipt(seq: int, prev_hash: str | None, receipt_type: str = "REFUSAL_RECEIPT") -> dict:
    body = {
        "seq": seq,
        "receipt_type": receipt_type,
        "zeroized": seq == 0,
        "prev_receipt_hash": prev_hash,
    }
    body["receipt_hash"] = _canon_hash(body)
    return body


class TestStandaloneVerifier(unittest.TestCase):
    def test_verification_chain_v1_ledger_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "verification_ledger.jsonl"
            h1 = "a" * 64
            h2 = "b" * 64
            rows = [
                {"bundle_id": "b1", "prev_hash": "0" * 64, "entry_sha256": h1},
                {"bundle_id": "b2", "prev_hash": h1, "entry_sha256": h2},
            ]
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            res = sv._verify_ledger_jsonl(p)
            self.assertTrue(res["valid"])
            self.assertEqual(res["schema_kind"], "VERIFICATION_CHAIN_V1")
            self.assertEqual(res["entries"], 2)
            self.assertEqual(res["head_hash"], h2)

    def test_verification_chain_v1_detects_broken_prev_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "verification_ledger.jsonl"
            rows = [
                {"bundle_id": "b1", "prev_hash": "0" * 64, "entry_sha256": "a" * 64},
                {"bundle_id": "b2", "prev_hash": "f" * 64, "entry_sha256": "b" * 64},
            ]
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            res = sv._verify_ledger_jsonl(p)
            self.assertFalse(res["valid"])
            self.assertIn("PREV_HASH_MISMATCH_LINE_2", res["errors"])

    def test_refusal_receipt_chain_v1_ledger_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "refusals.jsonl"
            r0 = _make_receipt(0, None, "ZEROIZATION_RECEIPT")
            r1 = _make_receipt(1, r0["receipt_hash"], "REFUSAL_RECEIPT")
            p.write_text("\n".join(json.dumps(r) for r in (r0, r1)) + "\n", encoding="utf-8")

            res = sv._verify_ledger_jsonl(p)
            self.assertTrue(res["valid"])
            self.assertEqual(res["schema_kind"], "REFUSAL_RECEIPT_CHAIN_V1")
            self.assertEqual(res["entries"], 2)
            self.assertEqual(res["head_hash"], r1["receipt_hash"])

    def test_embedded_chain_valid_with_canonical_hashes(self) -> None:
        r0 = _make_receipt(0, None, "ZEROIZATION_RECEIPT")
        r1 = _make_receipt(1, r0["receipt_hash"], "REFUSAL_RECEIPT")
        passport_obj = {
            "schema_version": "1.0",
            "ephemeral_evidence": {"records": [r0, r1]},
        }
        doc = {
            "passport": passport_obj,
            "seal": {"passport_sha256": _canon_hash(passport_obj)},
        }

        crypto = sv._verify_independent_crypto(doc, witness_key=None)
        self.assertTrue(crypto["checks"]["structure_valid"])
        self.assertTrue(crypto["checks"]["passport_digest_valid"])
        self.assertTrue(crypto["checks"]["embedded_chain_valid"])
        self.assertEqual(crypto["errors"], [])


if __name__ == "__main__":
    unittest.main()
