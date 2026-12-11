from __future__ import annotations

import copy
import dataclasses
import hashlib
import hmac
import json
import os
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List

from tools.forensic_passport import (
    CERTIFIED_BASELINE,
    _canonical_bytes,
    _sha256_bytes,
    build_forensic_passport,
    verify_forensic_passport,
)
from tools.witness_commitment import WitnessCommitmentError, WitnessCommitmentLedger

DEFAULT_REPORT_PATH = Path("reports/multilevel_sim_report.json")


@dataclass(frozen=True)
class MutationSpec:
    name: str
    target_failed_check: str
    require_frozen_baseline: bool
    mutate: Callable[[Dict[str, Any], bytes, Path, int], tuple[Dict[str, Any], bytes, Path | None]]


def _valid_sample_records() -> List[Dict[str, Any]]:
    h0 = hashlib.sha256(b"zeroize-event-0").hexdigest()
    h1 = hashlib.sha256(b"refusal-event-1").hexdigest()
    return [
        {
            "seq": 0,
            "receipt_type": "ZEROIZATION_RECEIPT",
            "zeroized": True,
            "prev_receipt_hash": None,
            "receipt_hash": h0,
        },
        {
            "seq": 1,
            "receipt_type": "REFUSAL_RECEIPT",
            "zeroized": True,
            "prev_receipt_hash": h0,
            "receipt_hash": h1,
        },
    ]


def _make_mock_repo_with_baseline_files(
    tmp_path: Path, content: bytes = b"simulated_baseline_content"
) -> Path:
    """ينشئ شجرة ملفات مؤقتة للنطاقات المعتمدة داخل مجلد مؤقت فقط."""
    for meta in CERTIFIED_BASELINE.values():
        file_rel = meta.get("file") if isinstance(meta, dict) else None
        if not file_rel:
            continue
        target = tmp_path / str(file_rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return tmp_path


def _lab_only_seal_passport(doc: Dict[str, Any], key: bytes) -> Dict[str, Any]:
    """مساعد مختبري معزول فقط لتوليد جواز أساس أو طفرة داخل المحاكاة؛ لا يُستخدم لإصدار جوازات معتمدة."""
    passport_obj = doc.get("passport")
    seal_obj = doc.get("seal")
    if not isinstance(passport_obj, dict) or not isinstance(seal_obj, dict):
        raise ValueError("INVALID_PASSPORT_STRUCTURE_FOR_LAB_SEAL")

    digest = _sha256_bytes(_canonical_bytes(passport_obj))
    seal_obj["passport_sha256"] = digest
    seal_obj["witness_mac_sha256"] = hmac.new(
        key, digest.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return doc


def _build_base_valid_passport(repo_root: Path, witness_key: bytes) -> Dict[str, Any]:
    """يبني جوازاً أساسياً صالحاً لاختبار حقن الطفرات عليه."""
    doc = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload={"records": _valid_sample_records()},
        witness_key=witness_key,
    )
    baseline_section = doc.get("passport", {}).get("certified_baseline", {})
    if isinstance(baseline_section, dict):
        for scope_key in CERTIFIED_BASELINE:
            if isinstance(baseline_section.get(scope_key), dict):
                baseline_section[scope_key]["matched"] = True
    return _lab_only_seal_passport(doc, witness_key)


def _mutate_tampered_payload_byte(
    doc: Dict[str, Any], _key: bytes, _repo: Path, salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    mutated = copy.deepcopy(doc)
    summary = mutated.setdefault("passport", {}).setdefault("verification_summary", {})
    if isinstance(summary, dict):
        summary["tampered_byte"] = 0xFF ^ (salt & 0x7F)
    return mutated, _key, None


def _mutate_seq_replay_mismatch(
    doc: Dict[str, Any], key: bytes, _repo: Path, salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    mutated = copy.deepcopy(doc)
    records = mutated.get("passport", {}).get("ephemeral_evidence", {}).get("records", [])
    if isinstance(records, list) and len(records) > 1 and isinstance(records[1], dict):
        records[1]["seq"] = 99 + salt
        records[1]["prev_receipt_hash"] = "f" * 64
    return _lab_only_seal_passport(mutated, key), key, None


def _mutate_forged_witness_mac(
    doc: Dict[str, Any], _key: bytes, _repo: Path, salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    mutated = copy.deepcopy(doc)
    seal = mutated.setdefault("seal", {})
    if isinstance(seal, dict):
        seal["witness_mac_sha256"] = f"{salt % 10}" * 64
    return mutated, _key, None


def _mutate_wrong_witness_key(
    doc: Dict[str, Any], _key: bytes, _repo: Path, _salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    wrong_key = os.urandom(32)
    return copy.deepcopy(doc), wrong_key, None


def _mutate_pre_zeroization_refusal(
    doc: Dict[str, Any], key: bytes, _repo: Path, salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    mutated = copy.deepcopy(doc)
    h0 = hashlib.sha256(f"premature-refusal-{salt}".encode("utf-8")).hexdigest()
    ephemeral = mutated.setdefault("passport", {}).setdefault("ephemeral_evidence", {})
    if isinstance(ephemeral, dict):
        ephemeral["records"] = [
            {
                "seq": 0,
                "receipt_type": "REFUSAL_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": None,
                "receipt_hash": h0,
            }
        ]
    return _lab_only_seal_passport(mutated, key), key, None


def _mutate_frozen_baseline_drift(
    doc: Dict[str, Any], _key: bytes, repo: Path, salt: int = 0
) -> tuple[Dict[str, Any], bytes, Path | None]:
    isolated_root = repo / "_drift_runs" / f"salt_{salt}"
    _make_mock_repo_with_baseline_files(
        isolated_root, content=f"drifted_baseline_content_{salt}".encode("utf-8")
    )
    return doc, _key, isolated_root


MUTATION_VECTORS: List[MutationSpec] = [
    MutationSpec(
        name="tampered_payload_byte",
        target_failed_check="seal_digest_valid",
        require_frozen_baseline=False,
        mutate=_mutate_tampered_payload_byte,
    ),
    MutationSpec(
        name="audit_seq_replay_mismatch",
        target_failed_check="refusal_chain_valid",
        require_frozen_baseline=False,
        mutate=_mutate_seq_replay_mismatch,
    ),
    MutationSpec(
        name="forged_witness_mac",
        target_failed_check="witness_mac_valid",
        require_frozen_baseline=False,
        mutate=_mutate_forged_witness_mac,
    ),
    MutationSpec(
        name="wrong_witness_key",
        target_failed_check="witness_mac_valid",
        require_frozen_baseline=False,
        mutate=_mutate_wrong_witness_key,
    ),
    MutationSpec(
        name="pre_zeroization_refusal_bypass",
        target_failed_check="refusal_chain_valid",
        require_frozen_baseline=False,
        mutate=_mutate_pre_zeroization_refusal,
    ),
    MutationSpec(
        name="frozen_baseline_drift",
        target_failed_check="frozen_baseline_valid",
        require_frozen_baseline=True,
        mutate=_mutate_frozen_baseline_drift,
    ),
]


def _run_witness_probe(witness_key: bytes, probe: str, salt: int) -> bool:
    ledger = WitnessCommitmentLedger(witness_key)
    args = {"service": "fail-closed-engine", "salt": salt}
    c = ledger.issue_commitment(
        tool_name="check_service_status",
        arguments=args,
        policy_sha256="pol-sim",
        session_calls=1,
    )

    if probe == "witness_arguments_toctou":
        try:
            ledger.verify_and_consume(
                c,
                tool_name="check_service_status",
                arguments={**args, "mutated": True},
                policy_sha256="pol-sim",
                session_calls=1,
            )
            return False
        except WitnessCommitmentError as exc:
            return exc.code == "FAIL_CLOSED_ARGUMENTS_DRIFT_TOCTOU"

    if probe == "witness_replay":
        ledger.verify_and_consume(
            c,
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-sim",
            session_calls=1,
        )
        try:
            ledger.verify_and_consume(
                c,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-sim",
                session_calls=1,
            )
            return False
        except WitnessCommitmentError as exc:
            return exc.code == "FAIL_CLOSED_COMMITMENT_REPLAY"

    if probe == "witness_mac_tamper":
        forged = dataclasses.replace(c, witness_mac="0" * 64)
        try:
            ledger.verify_and_consume(
                forged,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-sim",
                session_calls=1,
            )
            return False
        except WitnessCommitmentError as exc:
            return exc.code in {
                "FAIL_CLOSED_COMMITMENT_MISMATCH",
                "FAIL_CLOSED_WITNESS_MAC_INVALID",
            }

    return False


def _run_witness_enforcement_checks(
    witness_key: bytes,
    level_configs: List[tuple[str, int, int]],
) -> Dict[str, Any]:
    probes = ["witness_arguments_toctou", "witness_replay", "witness_mac_tamper"]
    total = 0
    blocked = 0
    by_probe: Dict[str, Dict[str, int]] = {
        p: {"attempts": 0, "blocked_fail_closed": 0} for p in probes
    }

    for _level_name, rounds, workers in level_configs:
        tasks = [(probe, r) for r in range(rounds) for probe in probes]
        if workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(_run_witness_probe, witness_key, probe, salt)
                    for probe, salt in tasks
                ]
                outcomes = [(tasks[i][0], futures[i].result()) for i in range(len(tasks))]
        else:
            outcomes = [(probe, _run_witness_probe(witness_key, probe, salt)) for probe, salt in tasks]

        for probe, ok_blocked in outcomes:
            total += 1
            by_probe[probe]["attempts"] += 1
            if ok_blocked:
                blocked += 1
                by_probe[probe]["blocked_fail_closed"] += 1

    return {
        "total_attempts": total,
        "blocked_fail_closed": blocked,
        "all_rejected": total > 0 and blocked == total,
        "by_probe": by_probe,
    }


def _evaluate_single_attempt(
    base_doc: Dict[str, Any],
    witness_key: bytes,
    tmp_repo: Path,
    spec: MutationSpec,
    salt: int,
) -> Dict[str, Any]:
    mutated_doc, active_key, live_root = spec.mutate(
        copy.deepcopy(base_doc), witness_key, tmp_repo, salt
    )
    t0 = time.perf_counter()
    report = verify_forensic_passport(
        mutated_doc,
        witness_key=active_key,
        require_frozen_baseline=spec.require_frozen_baseline,
        live_repo_root=live_root,
    )
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    rejected = not report.valid
    failed_checks = [k for k, ok in report.checks.items() if not ok]
    expected_check_failed = spec.target_failed_check in failed_checks
    fail_closed_ok = rejected and expected_check_failed

    return {
        "vector": spec.name,
        "salt": salt,
        "target_failed_check": spec.target_failed_check,
        "rejected_by_verifier": rejected,
        "expected_check_failed": expected_check_failed,
        "failed_checks": failed_checks,
        "verifier_errors": list(report.errors),
        "latency_ms": latency_ms,
        "action": "FAIL_CLOSED_REJECTED" if fail_closed_ok else "UNEXPECTED_ACCEPT",
    }


def _run_level(
    level_name: str,
    rounds_per_vector: int,
    workers: int,
    base_doc: Dict[str, Any],
    witness_key: bytes,
    tmp_repo: Path,
) -> Dict[str, Any]:
    tasks: List[tuple[MutationSpec, int]] = [
        (spec, r) for r in range(rounds_per_vector) for spec in MUTATION_VECTORS
    ]

    level_t0 = time.perf_counter()
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(_evaluate_single_attempt, base_doc, witness_key, tmp_repo, spec, salt)
                for spec, salt in tasks
            ]
            results = [f.result() for f in futures]
    else:
        results = [
            _evaluate_single_attempt(base_doc, witness_key, tmp_repo, spec, salt)
            for spec, salt in tasks
        ]
    wall_elapsed_ms = round((time.perf_counter() - level_t0) * 1000.0, 3)

    total = len(results)
    blocked = sum(1 for item in results if item["action"] == "FAIL_CLOSED_REJECTED")
    latencies = [item["latency_ms"] for item in results]
    avg_per_call_ms = round(sum(latencies) / max(1, total), 3)

    by_vector: Dict[str, Dict[str, int]] = {}
    for spec in MUTATION_VECTORS:
        v_items = [item for item in results if item["vector"] == spec.name]
        by_vector[spec.name] = {
            "attempts": len(v_items),
            "blocked_fail_closed": sum(
                1 for item in v_items if item["action"] == "FAIL_CLOSED_REJECTED"
            ),
        }

    return {
        "level": level_name,
        "rounds_per_vector": rounds_per_vector,
        "workers": workers,
        "total_attempts": total,
        "blocked_fail_closed": blocked,
        "all_rejected": total > 0 and blocked == total,
        "wall_elapsed_ms": wall_elapsed_ms,
        "avg_per_call_verify_latency_ms": avg_per_call_ms,
        "avg_verify_latency_ms": avg_per_call_ms,
        "max_verify_latency_ms": max(latencies) if latencies else 0.0,
        "by_vector": by_vector,
    }


def save_simulation_report(report: Dict[str, Any], output_path: Path = DEFAULT_REPORT_PATH) -> Path:
    """يحفظ تقرير المحاكاة بصيغة JSON ويعيد المسار النهائي."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path


def run_multi_level_simulation(
    target_profile: str = "synthetic_settlement_node_sim",
    low_rounds: int = 1,
    medium_rounds: int = 10,
    high_rounds: int = 30,
    high_workers: int = 8,
    output_path: Path | None = DEFAULT_REPORT_PATH,
) -> Dict[str, Any]:
    """يشغّل محاكاة الطفرات عبر المستويات الثلاثة (منخفض، متوسط، مرتفع) في بيئة مؤقتة معزولة."""
    witness_key = os.urandom(32)
    levels_config = [
        ("low", low_rounds, 1),
        ("medium", medium_rounds, 1),
        ("high_burst", high_rounds, high_workers),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_repo = _make_mock_repo_with_baseline_files(Path(tmp))
        base_doc = _build_base_valid_passport(tmp_repo, witness_key)

        base_report = verify_forensic_passport(
            base_doc,
            witness_key=witness_key,
            require_frozen_baseline=False,
            live_repo_root=None,
        )
        if not base_report.valid:
            raise RuntimeError(f"BASE_PASSPORT_INVALID: {base_report.errors}")

        level_reports = [
            _run_level(name, rounds, workers, base_doc, witness_key, tmp_repo)
            for name, rounds, workers in levels_config
        ]

    witness_report = _run_witness_enforcement_checks(witness_key, levels_config)

    total_attempts = sum(lvl["total_attempts"] for lvl in level_reports)
    total_blocked = sum(lvl["blocked_fail_closed"] for lvl in level_reports)

    result: Dict[str, Any] = {
        "schema_version": "hailab.multilevel_adversarial_sim.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "LAB_SANDBOX_REAL_VERIFIER",
        "target_profile": target_profile,
        "timing_note": "wall_elapsed_ms measures wall-clock duration per level; avg_per_call_verify_latency_ms measures per-call verification latency across tasks.",
        "overall_summary": {
            "total_attempts": total_attempts,
            "blocked_fail_closed": total_blocked,
            "all_levels_fail_closed": total_attempts > 0 and total_blocked == total_attempts,
        },
        "witness_enforcement": witness_report,
        "levels": level_reports,
    }

    if output_path is not None:
        saved_file = save_simulation_report(result, output_path)
        result["saved_to"] = str(saved_file)

    return result


if __name__ == "__main__":
    print(json.dumps(run_multi_level_simulation(), indent=2, ensure_ascii=False))
