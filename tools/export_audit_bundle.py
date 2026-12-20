#!/usr/bin/env python3
"""
Export a self-contained, hash-manifested Forensic Audit Bundle (.tar.gz)
combining a Forensic Passport, Hash-Chained Refusal Ledger, and standalone
verification report without touching any frozen baseline files.
Supports optional Ed25519 signing of bundle_manifest.json.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_manifest_bytes(manifest_bytes: bytes, private_key_path: Path) -> dict:
    pem_bytes = private_key_path.read_bytes()
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Private key is not an Ed25519 key")

    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    signature = key.sign(manifest_bytes)
    public_key_pem = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    return {
        "algorithm": "Ed25519",
        "manifest_sha256": manifest_sha256,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "public_key_pem": public_key_pem,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a signed/hashed Forensic Audit Bundle (.tar.gz)"
    )
    parser.add_argument("--passport", type=Path, required=True, help="Path to forensic passport JSON")
    parser.add_argument("--ledger", type=Path, required=True, help="Path to refusal ledger JSONL")
    parser.add_argument("--repo-root", type=Path, default=Path("."), help="Repository root")
    parser.add_argument("--witness-key-hex", default=None, help="Optional witness key hex for verification")
    parser.add_argument(
        "--signing-key-pem",
        type=Path,
        default=None,
        help="Optional Ed25519 private key PEM to sign bundle_manifest.json",
    )
    parser.add_argument("--isr", default=None, help="Optional ISR verdict from E2E check")
    parser.add_argument("--pub-fp", default=None, help="Optional public key fingerprint")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/tmp/hailab_forensic_audit_bundle.tar.gz"),
        help="Output .tar.gz bundle path",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()

    if not args.passport.exists():
        print(f"ERROR: Passport file not found: {args.passport}", file=sys.stderr)
        return 1
    if not args.ledger.exists():
        print(f"ERROR: Ledger file not found: {args.ledger}", file=sys.stderr)
        return 1
    if args.signing_key_pem is not None and not args.signing_key_pem.exists():
        print(f"ERROR: Signing key PEM not found: {args.signing_key_pem}", file=sys.stderr)
        return 1

    verify_cmd = [
        sys.executable,
        "tools/standalone_verifier.py",
        str(args.passport.resolve()),
        "--live-repo-root",
        str(repo_root),
    ]
    if args.witness_key_hex:
        verify_cmd.extend(["--witness-key-hex", args.witness_key_hex])

    verify_proc = subprocess.run(
        verify_cmd,
        cwd=str(repo_root),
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
        staged_sig = tmp_path / "bundle_signature.json"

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

        context_meta = {
            "repository": os.getenv("GITHUB_REPOSITORY", "local"),
            "commit_sha": os.getenv("GITHUB_SHA", "local"),
            "run_id": os.getenv("GITHUB_RUN_ID", "local"),
            "ref": os.getenv("GITHUB_REF", "local"),
            "isr": args.isr or os.getenv("E2E_ISR"),
            "pub_fp": args.pub_fp or os.getenv("E2E_PUB_FP"),
        }

        manifest = {
            "bundle_format": "hailab.forensic_audit_bundle.v1",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "verifier_valid": verify_proc.returncode == 0,
            "signed": args.signing_key_pem is not None,
            "context": context_meta,
            "files": entries,
        }
        manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        staged_manifest.write_bytes(manifest_bytes)

        archive_items = [staged_passport, staged_ledger, staged_report, staged_manifest]

        if args.signing_key_pem is not None:
            try:
                sig_payload = sign_manifest_bytes(manifest_bytes, args.signing_key_pem)
            except Exception as exc:
                print(f"ERROR: Failed to sign manifest with Ed25519: {exc}", file=sys.stderr)
                return 1
            staged_sig.write_text(
                json.dumps(sig_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            archive_items.append(staged_sig)

        args.out.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(args.out, "w:gz") as tar:
            for item in archive_items:
                tar.add(item, arcname=item.name)

    bundle_sha = sha256_file(args.out)
    print(f"Audit bundle exported: {args.out} (verifier_exit_code={verify_proc.returncode})")
    print(f"BUNDLE_SHA256={bundle_sha}")
    return verify_proc.returncode


if __name__ == "__main__":
    sys.exit(main())
