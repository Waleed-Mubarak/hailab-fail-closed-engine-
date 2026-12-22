#!/usr/bin/env python3
"""
Impossible State Reader for Fail-Closed Ledgers and Execution Seals.
Detects causal breaks, claim-vs-evidence contradictions, cumulative drift,
and cross-ledger split-brain forks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

try:
    from tools.mcp_fail_closed_gate import (
        GENESIS_SEAL_HASH,
        _normalize_caller_context,
        compute_chained_seal_hash,
    )
except Exception:
    GENESIS_SEAL_HASH = "GENESIS"
    _normalize_caller_context = None
    compute_chained_seal_hash = None


CONTRADICTION_ANOMALY_TYPES: set[str] = {
    "MISSING_RECEIPT_HASH",
    "INITIAL_REFUSAL_PREV_HASH_NOT_NONE",
    "CLAIM_EVIDENCE_RECEIPT_CHAIN_MISMATCH",
    "IMPOSSIBLE_SEAL_CHAIN_LINK",
    "CLAIM_EVIDENCE_SEAL_HASH_CONTRADICTION",
    "IMPOSSIBLE_COMMITMENT_REUSE",
    "CALLER_CONTEXT_HASH_CONTRADICTION",
    "SPLIT_BRAIN_SEAL_FORK",
}

DRIFT_ANOMALY_TYPES: set[str] = {
    "SUB_THRESHOLD_REFUSAL_STREAK_DRIFT",
    "CUMULATIVE_CALLER_CONTEXT_CHURN",
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _expected_caller_hashes(caller: dict[str, Any]) -> set[str]:
    hashes: set[str] = {_sha256_text(_canonical_json(caller))}
    if callable(_normalize_caller_context):
        try:
            _summary, norm_hash = _normalize_caller_context(caller)
            if isinstance(norm_hash, str) and norm_hash:
                hashes.add(norm_hash)
        except Exception:
            pass
    return hashes


def _summarize_anomaly_counts(anomalies: list[dict[str, Any]]) -> tuple[int, int]:
    contradictions_count = 0
    drift_signals_count = 0
    for item in anomalies:
        a_type = str(item.get("type") or "")
        if a_type in DRIFT_ANOMALY_TYPES or a_type.endswith("_DRIFT") or a_type.endswith("_CHURN"):
            drift_signals_count += 1
        elif a_type in CONTRADICTION_ANOMALY_TYPES or item.get("severity") == "CRITICAL":
            contradictions_count += 1
    return contradictions_count, drift_signals_count


def _recompute_verdict(anomalies: list[dict[str, Any]], score: float) -> tuple[float, str]:
    impossibility_score = min(100.0, round(score, 2))
    has_critical = any(a.get("severity") == "CRITICAL" for a in anomalies)
    if has_critical or impossibility_score >= 40.0:
        return impossibility_score, "IMPOSSIBLE_CONTRADICTION"
    if anomalies:
        return impossibility_score, "ANOMALOUS_DRIFT"
    return impossibility_score, "CONSISTENT"


def analyze_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []
    score = 0.0

    expected_refusal_seq: int | None = None
    prev_receipt_hash: str | None = None

    expected_seal_seq: int | None = None
    prev_seal_hash: str = GENESIS_SEAL_HASH

    seen_commitments: set[str] = set()
    refusal_streak = 0
    refusal_streak_alerts = 0
    caller_switches = 0
    last_caller_hash: str | None = None

    for idx, rec in enumerate(records):
        line_no = rec.get("_line_no", idx + 1)

        # 1. فحص سجل الرفض المتسلسل إن وُجد
        has_refusal_fields = any(
            k in rec for k in ("receipt_hash", "prev_receipt_hash", "receipt_type")
        )
        if has_refusal_fields:
            seq = rec.get("seq")
            r_hash = rec.get("receipt_hash")
            r_prev = rec.get("prev_receipt_hash")

            if not isinstance(r_hash, str) or not r_hash:
                anomalies.append({
                    "type": "MISSING_RECEIPT_HASH",
                    "severity": "CRITICAL",
                    "line": line_no,
                    "detail": "refusal record missing valid receipt_hash",
                })
                score += 40.0

            is_first_refusal = expected_refusal_seq is None
            if is_first_refusal:
                if _is_strict_int(seq) and seq != 0:
                    anomalies.append({
                        "type": "NON_ZERO_INITIAL_REFUSAL_SEQ",
                        "severity": "HIGH",
                        "line": line_no,
                        "detail": f"initial refusal seq started at {seq} instead of 0",
                    })
                    score += 20.0
                if seq == 0 and r_prev is not None:
                    anomalies.append({
                        "type": "INITIAL_REFUSAL_PREV_HASH_NOT_NONE",
                        "severity": "CRITICAL",
                        "line": line_no,
                        "detail": f"initial refusal seq=0 expected prev_receipt_hash=None, got {r_prev}",
                    })
                    score += 40.0
                if _is_strict_int(seq):
                    expected_refusal_seq = seq

            if expected_refusal_seq is not None and seq != expected_refusal_seq:
                anomalies.append({
                    "type": "CAUSAL_REFUSAL_SEQ_BREAK",
                    "severity": "HIGH",
                    "line": line_no,
                    "detail": f"expected seq={expected_refusal_seq}, got {seq}",
                })
                score += 25.0

            if not is_first_refusal and prev_receipt_hash is not None and r_prev != prev_receipt_hash:
                anomalies.append({
                    "type": "CLAIM_EVIDENCE_RECEIPT_CHAIN_MISMATCH",
                    "severity": "CRITICAL",
                    "line": line_no,
                    "detail": "prev_receipt_hash does not match prior receipt_hash",
                })
                score += 40.0

            if _is_strict_int(seq):
                expected_refusal_seq = seq + 1
            if isinstance(r_hash, str) and r_hash:
                prev_receipt_hash = r_hash

            refusal_streak += 1
            if refusal_streak >= 5 and refusal_streak_alerts < 2:
                refusal_streak_alerts += 1
                anomalies.append({
                    "type": "SUB_THRESHOLD_REFUSAL_STREAK_DRIFT",
                    "severity": "MEDIUM",
                    "line": line_no,
                    "detail": f"consecutive refusals reached {refusal_streak}",
                })
                score += 10.0
        else:
            refusal_streak = 0

        # 2. فحص سلسلة أختام التنفيذ إن وُجدت
        if "seal_hash" in rec or "seal_seq" in rec or "prev_seal_hash" in rec:
            s_seq = rec.get("seal_seq")
            s_prev = rec.get("prev_seal_hash")
            s_hash = rec.get("seal_hash")

            if expected_seal_seq is None:
                if _is_strict_int(s_seq) and s_seq != 0:
                    anomalies.append({
                        "type": "NON_ZERO_INITIAL_SEAL_SEQ",
                        "severity": "HIGH",
                        "line": line_no,
                        "detail": f"initial seal_seq started at {s_seq} instead of 0",
                    })
                    score += 20.0
                if _is_strict_int(s_seq):
                    expected_seal_seq = s_seq

            if expected_seal_seq is not None and s_seq != expected_seal_seq:
                anomalies.append({
                    "type": "CAUSAL_SEAL_SEQ_BREAK",
                    "severity": "HIGH",
                    "line": line_no,
                    "detail": f"expected seal_seq={expected_seal_seq}, got {s_seq}",
                })
                score += 25.0

            if s_prev != prev_seal_hash:
                anomalies.append({
                    "type": "IMPOSSIBLE_SEAL_CHAIN_LINK",
                    "severity": "CRITICAL",
                    "line": line_no,
                    "detail": f"expected prev_seal_hash={prev_seal_hash}, got {s_prev}",
                })
                score += 40.0

            if (
                callable(compute_chained_seal_hash)
                and _is_strict_int(s_seq)
                and isinstance(s_prev, str)
                and isinstance(s_hash, str)
            ):
                clean_rec = {k: v for k, v in rec.items() if k != "_line_no"}
                recomputed = compute_chained_seal_hash(clean_rec, prev_seal_hash=s_prev, seal_seq=s_seq)
                if recomputed != s_hash:
                    anomalies.append({
                        "type": "CLAIM_EVIDENCE_SEAL_HASH_CONTRADICTION",
                        "severity": "CRITICAL",
                        "line": line_no,
                        "detail": "recomputed seal_hash contradicts recorded seal_hash",
                    })
                    score += 45.0

            if _is_strict_int(s_seq):
                expected_seal_seq = s_seq + 1
            if isinstance(s_hash, str) and s_hash:
                prev_seal_hash = s_hash

        # 3. فحص إعادة استخدام الالتزامات أو تناقض سياق المُطلق
        cid = rec.get("commitment_id")
        if isinstance(cid, str) and cid:
            if cid in seen_commitments:
                anomalies.append({
                    "type": "IMPOSSIBLE_COMMITMENT_REUSE",
                    "severity": "CRITICAL",
                    "line": line_no,
                    "detail": f"commitment_id '{cid}' appeared more than once",
                })
                score += 45.0
            seen_commitments.add(cid)

        caller = rec.get("caller")
        caller_hash = rec.get("caller_context_sha256")
        if isinstance(caller, dict) and isinstance(caller_hash, str) and caller_hash:
            valid_hashes = _expected_caller_hashes(caller)
            if caller_hash not in valid_hashes:
                anomalies.append({
                    "type": "CALLER_CONTEXT_HASH_CONTRADICTION",
                    "severity": "CRITICAL",
                    "line": line_no,
                    "detail": "caller_context_sha256 does not match caller context",
                })
                score += 40.0

        if isinstance(caller_hash, str) and caller_hash:
            if last_caller_hash is not None and caller_hash != last_caller_hash:
                caller_switches += 1
            last_caller_hash = caller_hash

    if caller_switches >= 4:
        anomalies.append({
            "type": "CUMULATIVE_CALLER_CONTEXT_CHURN",
            "severity": "MEDIUM",
            "line": len(records),
            "detail": f"caller context switched {caller_switches} times across stream",
        })
        score += 12.0

    impossibility_score, verdict = _recompute_verdict(anomalies, score)
    contradictions_count, drift_signals_count = _summarize_anomaly_counts(anomalies)

    return {
        "records_analyzed": len(records),
        "anomalies_count": len(anomalies),
        "contradictions_count": contradictions_count,
        "drift_signals_count": drift_signals_count,
        "impossibility_score": impossibility_score,
        "verdict": verdict,
        "anomalies": anomalies,
    }


def analyze_ledger_pair(
    records_a: list[dict[str, Any]],
    records_b: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Cross-ledger ISR check with explicit branch attribution and isolated
    split-brain verdict so intra-branch scores do not mask cross-branch forks.
    """
    report_a = analyze_records(records_a)
    report_b = analyze_records(records_b)

    tagged_a = [{**item, "branch": "A"} for item in report_a["anomalies"]]
    tagged_b = [{**item, "branch": "B"} for item in report_b["anomalies"]]

    cross_anomalies: list[dict[str, Any]] = []
    cross_score = 0.0

    by_seq_a = {
        rec["seal_seq"]: rec
        for rec in records_a
        if _is_strict_int(rec.get("seal_seq")) and isinstance(rec.get("seal_hash"), str)
    }
    by_seq_b = {
        rec["seal_seq"]: rec
        for rec in records_b
        if _is_strict_int(rec.get("seal_seq")) and isinstance(rec.get("seal_hash"), str)
    }

    for seq in sorted(set(by_seq_a) & set(by_seq_b)):
        rec_a = by_seq_a[seq]
        rec_b = by_seq_b[seq]
        if rec_a.get("prev_seal_hash") == rec_b.get("prev_seal_hash") and rec_a.get("seal_hash") != rec_b.get("seal_hash"):
            cross_anomalies.append({
                "type": "SPLIT_BRAIN_SEAL_FORK",
                "severity": "CRITICAL",
                "branch": "CROSS",
                "line": seq,
                "detail": (
                    f"divergent seal_hash at seal_seq={seq} from identical "
                    f"prev_seal_hash={rec_a.get('prev_seal_hash')}"
                ),
            })
            cross_score += 45.0

    commits_a = {
        r["commitment_id"]
        for r in records_a
        if isinstance(r.get("commitment_id"), str) and r["commitment_id"]
    }
    commits_b = {
        r["commitment_id"]
        for r in records_b
        if isinstance(r.get("commitment_id"), str) and r["commitment_id"]
    }
    for cid in sorted(commits_a & commits_b):
        cross_anomalies.append({
            "type": "IMPOSSIBLE_COMMITMENT_REUSE",
            "severity": "CRITICAL",
            "branch": "CROSS",
            "line": 0,
            "detail": f"commitment_id '{cid}' appeared in both branches",
        })
        cross_score += 45.0

    merged = [*tagged_a, *tagged_b, *cross_anomalies]
    cross_score_capped, cross_verdict = _recompute_verdict(cross_anomalies, cross_score)
    contradictions_count, drift_signals_count = _summarize_anomaly_counts(merged)

    branch_verdicts = {report_a["verdict"], report_b["verdict"]}
    if "IMPOSSIBLE_CONTRADICTION" in branch_verdicts or cross_verdict == "IMPOSSIBLE_CONTRADICTION":
        pair_verdict = "IMPOSSIBLE_CONTRADICTION"
    elif "ANOMALOUS_DRIFT" in branch_verdicts or cross_verdict == "ANOMALOUS_DRIFT":
        pair_verdict = "ANOMALOUS_DRIFT"
    else:
        pair_verdict = "CONSISTENT"

    return {
        "branch_a_verdict": report_a["verdict"],
        "branch_b_verdict": report_b["verdict"],
        "cross_branch_verdict": cross_verdict,
        "cross_branch_score": cross_score_capped,
        "pair_verdict": pair_verdict,
        "records_analyzed": len(records_a) + len(records_b),
        "anomalies_count": len(merged),
        "contradictions_count": contradictions_count,
        "drift_signals_count": drift_signals_count,
        "impossibility_score": max(
            float(report_a["impossibility_score"]),
            float(report_b["impossibility_score"]),
            cross_score_capped,
        ),
        "verdict": pair_verdict,
        "anomalies": merged,
    }


def analyze_jsonl_file(path: Path) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    pre_anomalies: list[dict[str, Any]] = []
    pre_score = 0.0

    with path.open("r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                pre_anomalies.append({
                    "type": "MALFORMED_STREAM_LINE",
                    "severity": "HIGH",
                    "line": line_no,
                    "detail": f"JSON decode error: {exc}",
                })
                pre_score += 20.0
                continue

            if not isinstance(obj, dict):
                pre_anomalies.append({
                    "type": "NON_OBJECT_STREAM_RECORD",
                    "severity": "HIGH",
                    "line": line_no,
                    "detail": "record is not a JSON object",
                })
                pre_score += 20.0
                continue

            records.append({**obj, "_line_no": line_no})

    report = analyze_records(records)
    if pre_anomalies:
        merged_anomalies = [*pre_anomalies, *report["anomalies"]]
        merged_score = float(report["impossibility_score"]) + pre_score
        final_score, final_verdict = _recompute_verdict(merged_anomalies, merged_score)
        contradictions_count, drift_signals_count = _summarize_anomaly_counts(merged_anomalies)
        report["anomalies"] = merged_anomalies
        report["anomalies_count"] = len(merged_anomalies)
        report["contradictions_count"] = contradictions_count
        report["drift_signals_count"] = drift_signals_count
        report["impossibility_score"] = final_score
        report["verdict"] = final_verdict
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Impossible State Reader")
    parser.add_argument("ledger_file", type=Path, help="Path to JSONL ledger or seal log")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument(
        "--fail-on-contradiction",
        action="store_true",
        help="Exit with code 2 if verdict is IMPOSSIBLE_CONTRADICTION",
    )
    args = parser.parse_args(argv)

    if not args.ledger_file.is_file():
        sys.stderr.write(f"File not found: {args.ledger_file}\n")
        return 1

    started = time.perf_counter()
    report = analyze_jsonl_file(args.ledger_file)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    report["elapsed_ms"] = elapsed_ms

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            f"Verdict: {report['verdict']} | Score: {report['impossibility_score']} | "
            f"Anomalies: {report['anomalies_count']} "
            f"(contradictions={report['contradictions_count']}, drift={report['drift_signals_count']}) | "
            f"Elapsed: {elapsed_ms} ms\n"
        )
        for item in report["anomalies"]:
            sys.stdout.write(
                f"  - [{item['severity']}] line {item['line']} {item['type']}: {item['detail']}\n"
            )

    if args.fail_on_contradiction and report["verdict"] == "IMPOSSIBLE_CONTRADICTION":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
