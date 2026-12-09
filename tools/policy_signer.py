from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

POLICY_SCHEMA_VERSION = "hailab.fail_closed_policy.v1"
SIG_SCHEMA_VERSION = "hailab.policy_signature.v1"
EXPECTED_ALG = "Ed25519"


def canonical_policy_bytes(policy_obj: dict[str, Any]) -> bytes:
    return json.dumps(
        policy_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_policy_sha256(canonical_bytes: bytes) -> str:
    return compute_sha256_hex(canonical_bytes)


def compute_public_key_sha256(public_key: Ed25519PublicKey) -> str:
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return compute_sha256_hex(raw_bytes)


def load_json_object(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing required file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in: {path}")
    return data


def sign_policy(
    policy_path: Path,
    private_key_path: Path,
    sig_out_path: Path,
) -> dict[str, Any]:
    policy_obj = load_json_object(policy_path)
    if policy_obj.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported policy schema_version: {policy_obj.get('schema_version')}"
        )

    policy_id = policy_obj.get("policy_id")
    policy_version = policy_obj.get("version")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise ValueError("Policy missing non-empty 'policy_id'")
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise ValueError("Policy missing non-empty 'version'")

    canon_bytes = canonical_policy_bytes(policy_obj)
    policy_sha256 = compute_policy_sha256(canon_bytes)

    priv_pem = private_key_path.read_bytes()
    private_key = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Private key must be an Ed25519 key")

    public_key = private_key.public_key()
    public_key_sha256 = compute_public_key_sha256(public_key)

    signature = private_key.sign(canon_bytes)
    sig_payload: dict[str, Any] = {
        "schema_version": SIG_SCHEMA_VERSION,
        "policy_schema_version": POLICY_SCHEMA_VERSION,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
        "public_key_sha256": public_key_sha256,
        "signature_alg": EXPECTED_ALG,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }

    sig_out_path.parent.mkdir(parents=True, exist_ok=True)
    sig_out_path.write_text(
        json.dumps(sig_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return {
        "valid": True,
        "action": "sign",
        "policy_path": str(policy_path),
        "sig_path": str(sig_out_path),
        "policy_sha256": policy_sha256,
        "public_key_sha256": public_key_sha256,
    }


def verify_policy(
    policy_path: Path,
    sig_path: Path,
    public_key_path: Path,
) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    policy_sha256 = ""
    policy_id = ""
    policy_version = ""
    expected_pub_key_sha256: str | None = None
    actual_pub_key_sha256: str | None = None
    signature_bytes: bytes | None = None
    public_key: Ed25519PublicKey | None = None
    canon_bytes: bytes | None = None

    try:
        policy_obj = load_json_object(policy_path)
        policy_id = str(policy_obj.get("policy_id", ""))
        policy_version = str(policy_obj.get("version", ""))
        if policy_obj.get("schema_version") != POLICY_SCHEMA_VERSION:
            errors.append("POLICY_SCHEMA_MISMATCH")

        canon_bytes = canonical_policy_bytes(policy_obj)
        policy_sha256 = compute_policy_sha256(canon_bytes)

        sig_obj = load_json_object(sig_path)
        if sig_obj.get("schema_version") != SIG_SCHEMA_VERSION:
            errors.append("POLICY_SIG_SCHEMA_MISMATCH")
        if sig_obj.get("policy_schema_version") != POLICY_SCHEMA_VERSION:
            errors.append("POLICY_SIG_TARGET_SCHEMA_MISMATCH")
        if sig_obj.get("signature_alg") != EXPECTED_ALG:
            errors.append("POLICY_SIG_ALG_MISMATCH")

        sig_hash = sig_obj.get("policy_sha256")
        if not isinstance(sig_hash, str) or sig_hash != policy_sha256:
            errors.append("POLICY_SHA256_MISMATCH")

        raw_sig_pub_hash = sig_obj.get("public_key_sha256")
        if raw_sig_pub_hash is not None:
            if not isinstance(raw_sig_pub_hash, str) or not raw_sig_pub_hash.strip():
                errors.append("INVALID_PUBLIC_KEY_SHA256")
            else:
                expected_pub_key_sha256 = raw_sig_pub_hash.strip()

        sig_b64 = sig_obj.get("signature_b64")
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            errors.append("MISSING_OR_INVALID_SIGNATURE_B64")
        else:
            try:
                signature_bytes = base64.b64decode(sig_b64, validate=True)
            except Exception as exc:
                errors.append(f"INVALID_SIGNATURE_B64_ENCODING:{exc}")
                signature_bytes = None

        pub_pem = public_key_path.read_bytes()
        loaded_pub_key = serialization.load_pem_public_key(pub_pem)
        if not isinstance(loaded_pub_key, Ed25519PublicKey):
            errors.append("PUBLIC_KEY_NOT_ED25519")
        else:
            public_key = loaded_pub_key
            actual_pub_key_sha256 = compute_public_key_sha256(public_key)
            if (
                expected_pub_key_sha256 is not None
                and actual_pub_key_sha256 != expected_pub_key_sha256
            ):
                errors.append("PUBLIC_KEY_SHA256_MISMATCH")

        if (
            public_key is not None
            and signature_bytes is not None
            and canon_bytes is not None
        ):
            public_key.verify(signature_bytes, canon_bytes)

    except FileNotFoundError as exc:
        errors.append(f"MISSING_FILE:{exc}")
    except InvalidSignature:
        errors.append("POLICY_ED25519_SIGNATURE_INVALID")
    except Exception as exc:
        errors.append(f"POLICY_VERIFY_ERROR:{type(exc).__name__}:{exc}")

    is_valid = len(errors) == 0
    report: dict[str, Any] = {
        "valid": is_valid,
        "policy_path": str(policy_path),
        "sig_path": str(sig_path),
        "policy_id": policy_id,
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
        "public_key_sha256": actual_pub_key_sha256,
        "signature_verified": is_valid,
        "errors": errors,
    }
    return is_valid, report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sign and fail-closed verify declarative agent policy JSON with Ed25519."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign", help="Sign policy.json using an Ed25519 private key.")
    p_sign.add_argument("--policy", required=True, help="Path to policy.json")
    p_sign.add_argument("--private-key", required=True, help="Path to Ed25519 private key PEM")
    p_sign.add_argument("--sig-out", required=True, help="Output path for policy.sig.json")

    p_verify = sub.add_parser("verify", help="Verify policy.json signature (exit 2 on failure).")
    p_verify.add_argument("--policy", required=True, help="Path to policy.json")
    p_verify.add_argument("--sig", required=True, help="Path to policy.sig.json")
    p_verify.add_argument("--public-key", required=True, help="Path to Ed25519 public key PEM")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "sign":
        try:
            result = sign_policy(
                policy_path=Path(args.policy),
                private_key_path=Path(args.private_key),
                sig_out_path=Path(args.sig_out),
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:
            err_report = {
                "valid": False,
                "action": "sign",
                "errors": [f"SIGN_FAILED:{type(exc).__name__}:{exc}"],
            }
            print(json.dumps(err_report, indent=2, ensure_ascii=False))
            return 2

    if args.command == "verify":
        ok, report = verify_policy(
            policy_path=Path(args.policy),
            sig_path=Path(args.sig),
            public_key_path=Path(args.public_key),
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if ok else 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
