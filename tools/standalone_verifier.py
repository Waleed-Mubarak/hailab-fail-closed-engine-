#!/usr/bin/env python3
"""
Standalone Forensic Passport Verifier CLI.
Verifies a Forensic Passport JSON file against schema, digest, witness MAC,
refusal hash-chain integrity, and optional live frozen baseline checks.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from tools.forensic_passport import verify_forensic_passport


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone verifier for hailab.forensic_passport.v1 artifacts"
    )
    parser.add_argument("passport_json", type=Path, help="Path to forensic passport JSON")
    parser.add_argument(
        "--witness-key-hex",
        default=None,
        help="Hex-encoded witness key used to verify HMAC-SHA256 seal",
    )
    parser.add_argument(
        "--live-repo-root",
        type=Path,
        default=None,
        help="Optional repository root to verify live frozen baseline hashes",
    )
    parser.add_argument(
        "--allow-unverified-baseline",
        action="store_true",
        help="Allow passports where frozen baseline is not marked verified",
    )
    args = parser.parse_args(argv)

    if not args.passport_json.exists():
        print(
            json.dumps({"valid": False, "error": f"Passport file not found: {args.passport_json}"}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 1

    try:
        doc = json.loads(args.passport_json.read_text(encoding="utf-8"))
        wkey = bytes.fromhex(args.witness_key_hex) if args.witness_key_hex else None
        report = verify_forensic_passport(
            doc,
            witness_key=wkey,
            require_frozen_baseline=not args.allow_unverified_baseline,
            live_repo_root=args.live_repo_root.resolve() if args.live_repo_root else None,
        )
        print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
        return 0 if report.valid else 2
    except Exception as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
