import argparse
import json
import sys
from pathlib import Path
from typing import Any


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compute GRC Key Risk Indicators (KRIs) from a Fail-Closed MCP Gate ledger."
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        default=Path("ledger.jsonl"),
        help="Path to the JSONL audit ledger (default: ledger.jsonl)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    return parser.parse_args(argv)


def _extract_reason_text(entry: dict[str, Any]) -> str:
    parts: list[str] = []

    for key in ("reason", "error", "code", "reason_code"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())

    reasons_list = entry.get("reasons")
    if isinstance(reasons_list, list):
        for item in reasons_list:
            if isinstance(item, str) and item.strip():
                parts.append(item.strip())
            elif isinstance(item, dict):
                for k in ("code", "reason", "message"):
                    if isinstance(item.get(k), str) and item[k].strip():
                        parts.append(item[k].strip())

    checks = entry.get("checks")
    if isinstance(checks, dict):
        for check_name, passed in checks.items():
            if passed is False:
                parts.append(f"CHECK_FAILED:{check_name}")

    return " | ".join(parts).upper()


def _extract_status_text(entry: dict[str, Any]) -> str:
    raw = entry.get("status") or entry.get("decision")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().upper()

    receipt_type = str(entry.get("receipt_type") or "").strip().upper()
    if receipt_type == "REFUSAL_RECEIPT":
        return "REFUSED"

    if "ok" in entry and isinstance(entry.get("ok"), bool):
        return "OK" if entry["ok"] else "ERROR"

    return ""


def _extract_event_type_text(entry: dict[str, Any]) -> str:
    raw = entry.get("event") or entry.get("type") or entry.get("receipt_type")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().upper()
    if "bundle_id" in entry or "checks" in entry:
        return "BUNDLE_VERIFICATION"
    return ""


def analyze_ledger(ledger_path: Path) -> dict[str, Any]:
    if not ledger_path.exists():
        raise FileNotFoundError(f"Ledger file not found: {ledger_path}")

    total_events = 0
    executed_count = 0
    unauthorized_executions = 0
    refused_count = 0
    policy_violations = 0
    bypass_attempts = 0
    integrity_failures = 0
    human_approval_required = 0
    human_approval_granted = 0
    control_failures = 0

    for raw_line in ledger_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        total_events += 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            integrity_failures += 1
            control_failures += 1
            continue

        if not isinstance(entry, dict):
            integrity_failures += 1
            control_failures += 1
            continue

        status = _extract_status_text(entry)
        reason = _extract_reason_text(entry)
        event_type = _extract_event_type_text(entry)

        is_executed = status in {"ALLOW", "ALLOWED", "EXECUTED", "SUCCESS", "OK"}
        if is_executed:
            executed_count += 1
            has_commitment = bool(
                entry.get("commitment_id")
                or entry.get("commitment_hash")
                or entry.get("commitment")
                or "bundle_id" in entry
            )
            explicitly_unauthorized = (
                entry.get("unauthorized") is True
                or entry.get("authorized") is False
                or "UNAUTHORIZED" in reason
            )
            if explicitly_unauthorized or not has_commitment:
                unauthorized_executions += 1
        elif (
            status in {"DENY", "DENIED", "REFUSED", "REJECTED", "BLOCKED", "ERROR"}
            or str(entry.get("receipt_type") or "").upper() == "REFUSAL_RECEIPT"
        ):
            refused_count += 1

        if (
            "POLICY" in reason
            or "UNAUTHORIZED" in reason
            or "SCOPE" in reason
            or "TOOL_NOT_ALLOWED" in reason
        ):
            policy_violations += 1

        if "BYPASS" in reason or "DIRECT_HANDLER" in reason or "UNBOUND" in reason:
            bypass_attempts += 1

        if any(
            token in reason or token in event_type
            for token in (
                "TAMPER",
                "HASH_MISMATCH",
                "SIGNATURE",
                "MAC",
                "CORRUPT",
                "INTEGRITY",
                "ERR_BUNDLE_INVALID",
                "CHECK_FAILED:ARTIFACTS_INTEGRITY",
                "CHECK_FAILED:MANIFEST_SCHEMA",
            )
        ):
            integrity_failures += 1

        if entry.get("requires_human_approval") is True or "HUMAN_APPROVAL" in reason:
            human_approval_required += 1
            if entry.get("human_approved") is True or status in {"ALLOW", "EXECUTED", "OK"}:
                human_approval_granted += 1

        if (
            any(
                token in reason or token in status
                for token in (
                    "TOOL_EXECUTION_ERROR",
                    "CONTROL_FAILURE",
                    "FAIL_CLOSED_LOCK",
                    "PASSPORT_SIGNATURE_INVALID",
                    "ERR_BUNDLE_INVALID",
                    "CHECK_FAILED:",
                )
            )
            or (entry.get("ok") is False and "bundle_id" in entry)
        ):
            control_failures += 1

    def _rate(numerator: int, denominator: int) -> float:
        return round((numerator / denominator) * 100.0, 2) if denominator > 0 else 0.0

    return {
        "ledger_path": str(ledger_path),
        "total_events": total_events,
        "executed_events": executed_count,
        "refused_events": refused_count,
        "indicators": {
            "unauthorized_execution_rate_pct": _rate(
                unauthorized_executions, executed_count
            ),
            "policy_violation_rate_pct": _rate(policy_violations, total_events),
            "gateway_bypass_attempts": bypass_attempts,
            "evidence_integrity_failures": integrity_failures,
            "refusal_rate_pct": _rate(refused_count, total_events),
            "critical_action_human_approval_rate_pct": _rate(
                human_approval_granted, human_approval_required
            ),
            "control_failure_rate_pct": _rate(control_failures, total_events),
        },
        "raw_counts": {
            "unauthorized_executions": unauthorized_executions,
            "policy_violations": policy_violations,
            "bypass_attempts": bypass_attempts,
            "integrity_failures": integrity_failures,
            "human_approval_required": human_approval_required,
            "human_approval_granted": human_approval_granted,
            "control_failures": control_failures,
        },
    }


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_ledger(args.ledger)
    except OSError as exc:
        print(f"KRI_REPORT_ERROR: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    ind = report["indicators"]
    print(f"GRC KRI Report — {report['ledger_path']}")
    print(f"Total Ledger Events: {report['total_events']}")
    print(f"- Unauthorized Execution Rate: {ind['unauthorized_execution_rate_pct']}%")
    print(f"- Policy Violation Rate: {ind['policy_violation_rate_pct']}%")
    print(f"- Gateway Bypass Attempts: {ind['gateway_bypass_attempts']}")
    print(f"- Evidence Integrity Failures: {ind['evidence_integrity_failures']}")
    print(f"- Refusal Rate (Review for False Rejections): {ind['refusal_rate_pct']}%")
    print(
        f"- Critical Action Human Approval Rate: "
        f"{ind['critical_action_human_approval_rate_pct']}%"
    )
    print(f"- Control Failure Rate: {ind['control_failure_rate_pct']}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
