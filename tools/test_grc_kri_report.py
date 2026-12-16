import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tools import grc_kri_report


class TestGrcKriReport(unittest.TestCase):
    def _write_ledger(self, tmp_dir: Path, lines: list[str], name: str = "ledger.jsonl") -> Path:
        path = tmp_dir / name
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return path

    def test_empty_ledger_avoids_division_by_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = self._write_ledger(Path(tmp), [])
            report = grc_kri_report.analyze_ledger(ledger)

        self.assertEqual(report["total_events"], 0)
        self.assertEqual(report["executed_events"], 0)
        self.assertEqual(report["refused_events"], 0)

        indicators = report["indicators"]
        self.assertEqual(indicators["unauthorized_execution_rate_pct"], 0.0)
        self.assertEqual(indicators["policy_violation_rate_pct"], 0.0)
        self.assertEqual(indicators["gateway_bypass_attempts"], 0)
        self.assertEqual(indicators["evidence_integrity_failures"], 0)
        self.assertEqual(indicators["refusal_rate_pct"], 0.0)
        self.assertEqual(indicators["critical_action_human_approval_rate_pct"], 0.0)
        self.assertEqual(indicators["control_failure_rate_pct"], 0.0)

    def test_mixed_events_rates_and_raw_counts(self) -> None:
        lines = [
            json.dumps({
                "status": "ALLOW",
                "commitment_id": "cmt-1",
                "requires_human_approval": True,
                "human_approved": True,
            }),
            json.dumps({
                "status": "EXECUTED",
                "unauthorized": True,
                "reason": "UNAUTHORIZED_CALLER",
            }),
            json.dumps({
                "receipt_type": "REFUSAL_RECEIPT",
                "reason": "POLICY_VIOLATION:TOOL_NOT_ALLOWED",
            }),
            json.dumps({
                "status": "DENY",
                "reason": "DIRECT_HANDLER_BYPASS",
                "requires_human_approval": True,
                "human_approved": False,
            }),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            ledger = self._write_ledger(Path(tmp), lines)
            report = grc_kri_report.analyze_ledger(ledger)

        self.assertEqual(report["total_events"], 4)
        self.assertEqual(report["executed_events"], 2)
        self.assertEqual(report["refused_events"], 2)

        ind = report["indicators"]
        self.assertEqual(ind["unauthorized_execution_rate_pct"], 50.0)
        self.assertEqual(ind["policy_violation_rate_pct"], 50.0)
        self.assertEqual(ind["gateway_bypass_attempts"], 1)
        self.assertEqual(ind["evidence_integrity_failures"], 0)
        self.assertEqual(ind["refusal_rate_pct"], 50.0)
        self.assertEqual(ind["critical_action_human_approval_rate_pct"], 50.0)
        self.assertEqual(ind["control_failure_rate_pct"], 0.0)

        counts = report["raw_counts"]
        self.assertEqual(counts["unauthorized_executions"], 1)
        self.assertEqual(counts["policy_violations"], 2)
        self.assertEqual(counts["bypass_attempts"], 1)
        self.assertEqual(counts["human_approval_required"], 2)
        self.assertEqual(counts["human_approval_granted"], 1)

    def test_corrupt_jsonl_line_increments_integrity_and_control_failures(self) -> None:
        lines = [
            "{not-valid-json",
            json.dumps({"bundle_id": "b-1", "checks": {"ARTIFACTS_INTEGRITY": False}}),
            json.dumps({"status": "ERROR", "reason": "FAIL_CLOSED_LOCK"}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            ledger = self._write_ledger(Path(tmp), lines)
            report = grc_kri_report.analyze_ledger(ledger)

        self.assertEqual(report["total_events"], 3)
        self.assertEqual(report["raw_counts"]["integrity_failures"], 2)
        self.assertEqual(report["indicators"]["evidence_integrity_failures"], 2)
        self.assertEqual(report["raw_counts"]["control_failures"], 2)
        self.assertEqual(report["indicators"]["control_failure_rate_pct"], 66.67)

    def test_refusal_reasons_list_and_verification_bundle(self) -> None:
        lines = [
            json.dumps({
                "receipt_type": "REFUSAL_RECEIPT",
                "reasons": ["POLICY_VIOLATION:FORBIDDEN_TOOL", "DIRECT_HANDLER_BYPASS"],
            }),
            json.dumps({
                "bundle_id": "verify-1",
                "ok": False,
                "reason_code": "PASSPORT_SIGNATURE_INVALID",
                "checks": {"ARTIFACTS_INTEGRITY": False},
            }),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            ledger = self._write_ledger(Path(tmp), lines)
            report = grc_kri_report.analyze_ledger(ledger)

        self.assertEqual(report["total_events"], 2)
        self.assertEqual(report["refused_events"], 2)
        self.assertGreaterEqual(report["raw_counts"]["policy_violations"], 1)
        self.assertGreaterEqual(report["raw_counts"]["bypass_attempts"], 1)
        self.assertGreaterEqual(report["raw_counts"]["integrity_failures"], 1)
        self.assertGreater(report["raw_counts"]["control_failures"], 0)

    def test_missing_ledger_raises_file_not_found_and_cli_exits_nonzero(self) -> None:
        missing = Path("/nonexistent/path/missing_ledger.jsonl")
        with self.assertRaises(FileNotFoundError):
            grc_kri_report.analyze_ledger(missing)

        exit_code = grc_kri_report.main(["--ledger", str(missing), "--format", "json"])
        self.assertEqual(exit_code, 1)

    def test_cli_json_and_text_output_formats(self) -> None:
        lines = [json.dumps({"status": "ALLOW", "commitment_id": "cmt-42"})]
        with tempfile.TemporaryDirectory() as tmp:
            ledger = self._write_ledger(Path(tmp), lines)

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                rc_json = grc_kri_report.main(["--ledger", str(ledger), "--format", "json"])
            self.assertEqual(rc_json, 0)
            parsed = json.loads(buf_json.getvalue())
            self.assertEqual(parsed["total_events"], 1)
            self.assertEqual(parsed["executed_events"], 1)
            self.assertIn("indicators", parsed)
            self.assertIn("raw_counts", parsed)

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                rc_text = grc_kri_report.main(["--ledger", str(ledger), "--format", "text"])
            self.assertEqual(rc_text, 0)
            output_text = buf_text.getvalue()
            self.assertIn("GRC KRI Report", output_text)
            self.assertIn("Total Ledger Events: 1", output_text)

    @patch("sys.argv", ["grc_kri_report.py", "--format", "json"])
    def test_parse_args_uses_default_ledger_when_omitted(self) -> None:
        args = grc_kri_report.parse_args()
        self.assertEqual(args.ledger, Path("ledger.jsonl"))
        self.assertEqual(args.format, "json")


if __name__ == "__main__":
    unittest.main()
