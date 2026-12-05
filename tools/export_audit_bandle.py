#!/usr/bin/env python3
"""
Export a self-contained, hash-manifested Forensic Audit Bundle (.tar.gz)
combining a Forensic Passport, Hash-Chained Refusal Ledger, and standalone
verification report without touching any frozen baseline files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a signed/hashed Forensic Audit Bundle (.tar.gz)"
    )
    parser.add_argument("--passport", type=Path, required=True, help="Path to forensic passport JSON")
    parser.add_argument("--ledger", type=Path, required=True, help="Path to refusal ledger JSONL")
    parser.add_argument("--repo-root", type=Path, default=Path("."), help="Repository root")
    parser.add_argument("--witness-key-hex", default=None, help="Optional witness key hex for verification")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/tmp/hailab_forensic_audit_bundle.tar.gz"),
        help="Output .tar.gz bundle path",
    )
    args = parser.parse_args(argv)

    if not args.passport.exists():
        print(f"ERROR: Passport file not found: {args.passport}", file=sys.stderr)
        return 1
    if not args.ledger.exists():
        print(f"ERROR: Ledger file not found: {args.ledger}", file=sys.stderr)
        return 1

    verify_cmd = [
        sys.executable,
        "tools/standalone_verifier.py",
        str(args.passport),
        "--live-repo-root",
        str(args.repo_root.resolve()),
    ]
    if args.witness_key_hex:
        verify_cmd.extend(["--witness-key-hex", args.witness_key_hex])

    verify_proc = subprocess.run(
        verify_cmd,
        text=True,
        capture_output=True,
        check=False,
    )

    with tempfile.TemporaryDirectory(prefix="hailab_audit_bundle_") as tmpdir:
        tmp_path = Path(tmpdir)
        staged_passport = tmp_path / "forensic_passport.json"
        staged_ledger = tmp_path / "refusal_ledger.jsonl"
        staged_report = tmp_path / "verification_report.json"
        staged_manifest = tmp_path / "bundle_manifest.json"

        staged_passport.write_bytes(args.passport.read_bytes())
        staged_ledger.write_bytes(args.ledger.read_bytes())

        report_payload = {
            "verifier_exit_code": verify_proc.returncode,
            "verifier_stdout": verify_proc.stdout.strip(),
            "verifier_stderr": verify_proc.stderr.strip(),
        }
        staged_report.write_text(
            json.dumps(report_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        entries = []
        for item in (staged_passport, staged_ledger, staged_report):
            entries.append(
                {
                    "name": item.name,
                    "size_bytes": item.stat().st_size,
                    "sha256": sha256_file(item),
                }
            )

        manifest = {
            "bundle_format": "hailab.forensic_audit_bundle.v1",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "verifier_valid": verify_proc.returncode == 0,
            "files": entries,
        }
        staged_manifest.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        args.out.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(args.out, "w:gz") as tar:
            for item in (staged_passport, staged_ledger, staged_report, staged_manifest):
                tar.add(item, arcname=item.name)

    print(f"Audit bundle exported: {args.out} (verifier_exit_code={verify_proc.returncode})")
    return verify_proc.returncode


if __name__ == "__main__":
    sys.exit(main())
