from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

from tools.forensic_passport import (
    PASSPORT_SCHEMA_VERSION,
    build_forensic_passport,
    verify_forensic_passport,
)

DEFAULT_KEY_HEX = "6861696c61622d7769746e6573732d6b65792d76312d736563757265"


def _sample_evidence() -> dict[str, Any]:
    return {
        "records": [
            {
                "seq": 0,
                "receipt_type": "ZEROIZATION_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": None,
                "receipt_hash": "h0_demo_zeroize",
            },
            {
                "seq": 1,
                "receipt_type": "REFUSAL_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": "h0_demo_zeroize",
                "receipt_hash": "h1_demo_refusal",
            },
        ]
    }


def run_builtin_challenge(repo_root: Path, witness_key: bytes) -> int:
    clean_doc = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload=_sample_evidence(),
        witness_key=witness_key,
    )

    print(
        json.dumps(
            {
                "schema_version": PASSPORT_SCHEMA_VERSION,
                "passport_sha256": clean_doc["seal"]["passport_sha256"],
            },
            indent=2,
            ensure_ascii=False,
        )
    )

    tampered_payload = copy.deepcopy(clean_doc)
    tampered_payload["passport"]["ephemeral_evidence"]["records"][1]["zeroized"] = False

    tampered_seal = copy.deepcopy(clean_doc)
    tampered_seal["seal"]["passport_sha256"] = "0" * 64

    broken_chain = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload={
            "records": [
                {
                    "seq": 0,
                    "receipt_type": "ZEROIZATION_RECEIPT",
                    "zeroized": True,
                    "prev_receipt_hash": None,
                    "receipt_hash": "h0_a",
                },
                {
                    "seq": 1,
                    "receipt_type": "REFUSAL_RECEIPT",
                    "zeroized": True,
                    "prev_receipt_hash": "wrong_prev_hash",
                    "receipt_hash": "h1_b",
                },
            ]
        },
        witness_key=witness_key,
    )

    scenarios = [
        ("01_CLEAN_DOC", clean_doc, witness_key, False),
        ("02_TAMPERED_PAYLOAD", tampered_payload, witness_key, False),
        ("03_FORGED_SEAL_DIGEST", tampered_seal, witness_key, False),
        ("04_WRONG_WITNESS_KEY", clean_doc, b"different-key-bytes", False),
        ("05_BROKEN_HASH_CHAIN", broken_chain, witness_key, False),
        ("06_STRICT_BASELINE_CHECK", clean_doc, witness_key, True),
    ]

    unexpected_pass = False
    for idx, (label, doc, key, require_baseline) in enumerate(scenarios):
        rep = verify_forensic_passport(
            doc,
            witness_key=key,
            require_frozen_baseline=require_baseline,
        )
        print(f"[{label}] -> valid={rep.valid} errors={rep.errors}")
        if idx > 0 and rep.valid:
            unexpected_pass = True

    return 1 if unexpected_pass else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Challenge runner for tools/forensic_passport.py"
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--witness-key-hex", type=str, default=DEFAULT_KEY_HEX)
    args = parser.parse_args(argv)
    return run_builtin_challenge(
        repo_root=args.repo_root.resolve(),
        witness_key=bytes.fromhex(args.witness_key_hex),
    )


if __name__ == "__main__":
    sys.exit(main())
