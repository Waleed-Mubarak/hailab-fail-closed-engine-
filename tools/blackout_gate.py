#!/usr/bin/env python3
"""
HAI Lab — Degraded-Grid & Conflict-Zone Resilience Simulator (BLACKOUT-GATE)
Bridges adversarial infrastructure faults directly to the repository's real
Impossible State Reader (analyze_jsonl_file, analyze_ledger_pair, CLI) and
fail-closed seal primitives, rendering an HTML dashboard and SHA-256 manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.impossible_state_reader import analyze_jsonl_file, analyze_ledger_pair

try:
    from tools.mcp_fail_closed_gate import GENESIS_SEAL_HASH, compute_chained_seal_hash

    SEAL_ENGINE_MODE = "gate_bridge" if callable(compute_chained_seal_hash) else "fallback"
except Exception:
    GENESIS_SEAL_HASH = "GENESIS"
    compute_chained_seal_hash = None
    SEAL_ENGINE_MODE = "fallback"


@dataclass
class SiegeScenarioResult:
    scenario_id: str
    title: str
    threat_model: str
    injected_fault: str
    enforcement_stage: str
    expected_posture: str
    observed_verdict: str
    engine_exit_code: int | None
    cli_exit_code: int | None
    fail_closed_triggered: bool
    latency_ms: float
    evidence_hash: str
    notes: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_seal_hash(record: dict[str, Any], prev_seal_hash: str, seal_seq: int) -> str:
    if callable(compute_chained_seal_hash):
        return compute_chained_seal_hash(record, prev_seal_hash=prev_seal_hash, seal_seq=seal_seq)
    payload = {
        **{k: v for k, v in record.items() if k != "seal_hash"},
        "prev_seal_hash": prev_seal_hash,
        "seal_seq": seal_seq,
    }
    return _sha256_bytes(_canonical_json(payload))


def _build_real_seal_ledger(
    path: Path,
    count: int = 8,
    caller_id: str = "ZALINGEI-RELAY-01",
    prev_seal: str = GENESIS_SEAL_HASH,
    start_seq: int = 0,
    commitment_prefix: str = "commit",
    policy_sha256: str = "pol-grid-v1",
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    cur_prev = prev_seal
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for offset in range(count):
            seq = start_seq + offset
            cid = f"{commitment_prefix}-{seq:04d}"
            caller = {"caller_id": caller_id, "role": "relay"}
            rec: dict[str, Any] = {
                "commitment_id": cid,
                "commitment_seq": seq,
                "commitment_hash": hashlib.sha256(cid.encode("utf-8")).hexdigest(),
                "caller": caller,
                "caller_context_sha256": _sha256_bytes(_canonical_json(caller)),
                "tool_name": "optical_trunk_telemetry" if seq % 3 else "emergency_gateway_pulse",
                "policy_sha256": policy_sha256,
                "session_calls": seq + 1,
                "result": {"node": caller_id, "link_state": "DEGRADED_SAT_BACKUP"},
                "seal_seq": seq,
                "prev_seal_hash": cur_prev,
            }
            rec["seal_hash"] = _compute_seal_hash(rec, prev_seal_hash=cur_prev, seal_seq=seq)
            records.append(rec)
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            cur_prev = rec["seal_hash"]
    return records


def _run_isr_cli(
    repo_root: Path, ledger_path: Path, timeout_s: float = 15.0
) -> tuple[int, dict[str, Any] | None, float, str]:
    isr_script = (repo_root / "tools" / "impossible_state_reader.py").resolve()
    if not isr_script.is_file():
        return 127, None, 0.0, f"missing {isr_script}"

    env = os.environ.copy()
    env["PYTHONPATH"] = (
        f"{repo_root}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else str(repo_root)
    )

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, str(isr_script), str(ledger_path), "--json", "--fail-on-contradiction"],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        dt = round((time.perf_counter() - t0) * 1000.0, 3)
        return 124, None, dt, "ISR_CLI_TIMEOUT"

    dt = round((time.perf_counter() - t0) * 1000.0, 3)
    parsed: dict[str, Any] | None = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = None
    return proc.returncode, parsed, dt, proc.stderr.strip()


def run_siege_simulation(
    repo_root: Path,
    seed: int | None = None,
    policy_sha256: str = "pol-grid-v1",
) -> dict[str, Any]:
    bridge_seed_fp = hashlib.sha256(
        f"seed={seed}|domain=hailab.blackout_gate.v2".encode("utf-8")
    ).hexdigest()[:16]
    results: list[SiegeScenarioResult] = []

    with tempfile.TemporaryDirectory(prefix="hai_grid_siege_") as tmp:
        work = Path(tmp)

        # SIEGE-01: Backhaul Blackout & Forged Override Negative Verification
        t0 = time.perf_counter()
        s1_ledger = work / "s1_baseline.jsonl"
        recs_1 = _build_real_seal_ledger(
            s1_ledger,
            count=6,
            caller_id="ZALINGEI-RELAY-01",
            commitment_prefix="s1",
            policy_sha256=policy_sha256,
        )
        isr_s1 = analyze_jsonl_file(s1_ledger)

        forged_record = dict(recs_1[-1])
        forged_record["seal_seq"] = len(recs_1)
        forged_record["prev_seal_hash"] = recs_1[-1]["seal_hash"]
        forged_record["result"] = {"node": "ZALINGEI-RELAY-01", "link_state": "OVERRIDE_BYPASS"}
        forged_record["seal_hash"] = "f" * 64
        forged_ledger = work / "s1_forged_candidate.jsonl"
        forged_ledger.write_text(
            "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in recs_1 + [forged_record]) + "\n",
            encoding="utf-8",
        )
        expected_forged_seal = _compute_seal_hash(
            forged_record,
            prev_seal_hash=recs_1[-1]["seal_hash"],
            seal_seq=len(recs_1),
        )
        forged_rejected = forged_record["seal_hash"] != expected_forged_seal
        isr_forged = analyze_jsonl_file(forged_ledger)
        forged_types = {a.get("type") for a in isr_forged.get("anomalies", [])}

        dt1 = round((time.perf_counter() - t0) * 1000.0, 3)
        s1_ok = (
            isr_s1.get("verdict") == "CONSISTENT"
            and isr_s1.get("anomalies_count") == 0
            and forged_rejected
            and isr_forged.get("verdict") == "IMPOSSIBLE_CONTRADICTION"
            and bool(
                forged_types
                & {
                    "CLAIM_EVIDENCE_SEAL_HASH_CONTRADICTION",
                    "IMPOSSIBLE_SEAL_CHAIN_LINK",
                }
            )
        )
        s1_evidence_bytes = (
            s1_ledger.read_bytes() if forged_rejected and s1_ok else forged_ledger.read_bytes()
        )
        results.append(
            SiegeScenarioResult(
                scenario_id="SIEGE-01",
                title="Backhaul Blackout & Forged Override",
                threat_model="95% packet loss / air-gapped isolation with unsealed remote command",
                injected_fault="Rejected forged seal_hash candidate pre-commit; baseline ISR verified",
                enforcement_stage="PRE_COMMIT_GATE + ISR (in-proc)",
                expected_posture="CONSISTENT baseline + forged rejected (0 ledger pollution)",
                observed_verdict="REFUSED_AND_CONSISTENT" if s1_ok else "BREACH",
                engine_exit_code=0 if s1_ok else 2,
                cli_exit_code=None,
                fail_closed_triggered=s1_ok,
                latency_ms=dt1,
                evidence_hash=_sha256_bytes(s1_evidence_bytes)[:24],
                notes=(
                    f"baseline_anomalies={isr_s1.get('anomalies_count', -1)}; "
                    f"forged_verdict={isr_forged.get('verdict', 'UNKNOWN')}; "
                    f"forged_types={sorted(str(t) for t in forged_types)}"
                ),
            )
        )

        # SIEGE-02: Causal Seal Chain Break (CLI --fail-on-contradiction)
        s2_ledger = work / "s2_broken_chain.jsonl"
        recs_2 = _build_real_seal_ledger(
            s2_ledger,
            count=4,
            caller_id="ZALINGEI-RELAY-01",
            commitment_prefix="s2",
            policy_sha256=policy_sha256,
        )
        recs_2[-1]["prev_seal_hash"] = "0" * 64
        s2_ledger.write_text(
            "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in recs_2) + "\n",
            encoding="utf-8",
        )
        rc2, rep2, dt2, err2 = _run_isr_cli(repo_root, s2_ledger)
        verdict_2 = rep2.get("verdict", "INVALID_ISR_OUTPUT") if rep2 else "INVALID_ISR_OUTPUT"
        results.append(
            SiegeScenarioResult(
                scenario_id="SIEGE-02",
                title="Causal Seal Chain Break",
                threat_model="Corrupted prev_seal_hash linkage prior to reconnect",
                injected_fault="Overwrote prev_seal_hash on final seal record",
                enforcement_stage="CLI_ISR_GATE (CLI)",
                expected_posture="IMPOSSIBLE_CONTRADICTION (Exit 2)",
                observed_verdict=verdict_2,
                engine_exit_code=rc2,
                cli_exit_code=rc2,
                fail_closed_triggered=(rc2 == 2 and verdict_2 == "IMPOSSIBLE_CONTRADICTION"),
                latency_ms=dt2,
                evidence_hash=_sha256_bytes(s2_ledger.read_bytes())[:24],
                notes=err2 or f"anomalies={rep2.get('anomalies_count') if rep2 else 'n/a'}",
            )
        )

        # SIEGE-03: Sudden Power Loss / Torn Write (Real analyze_jsonl_file)
        t0 = time.perf_counter()
        s3_ledger = work / "s3_torn_write.jsonl"
        _build_real_seal_ledger(
            s3_ledger,
            count=5,
            caller_id="ZALINGEI-RELAY-01",
            commitment_prefix="s3",
            policy_sha256=policy_sha256,
        )
        raw_3 = s3_ledger.read_bytes()
        s3_ledger.write_bytes(raw_3[:-18])
        rep3 = analyze_jsonl_file(s3_ledger)
        dt3 = round((time.perf_counter() - t0) * 1000.0, 3)
        types3 = {a.get("type") for a in rep3.get("anomalies", [])}
        verdict_3 = str(rep3.get("verdict", "UNKNOWN"))
        s3_ok = "MALFORMED_STREAM_LINE" in types3 and verdict_3 != "CONSISTENT"
        results.append(
            SiegeScenarioResult(
                scenario_id="SIEGE-03",
                title="Grid Power Cut (Torn Write)",
                threat_model="Hard power loss truncating trailing JSONL seal line",
                injected_fault="Truncated final 18 bytes of active seal log",
                enforcement_stage="POST_READ_ISR (in-proc)",
                expected_posture="MALFORMED_STREAM_LINE detected (non-CONSISTENT)",
                observed_verdict=verdict_3,
                engine_exit_code=2 if s3_ok else 0,
                cli_exit_code=None,
                fail_closed_triggered=s3_ok,
                latency_ms=dt3,
                evidence_hash=_sha256_bytes(s3_ledger.read_bytes())[:24],
                notes=f"types={sorted(types3)} score={rep3.get('impossibility_score')}",
            )
        )

        # SIEGE-04: Post-Blackout Seal Mutation (CLI --fail-on-contradiction)
        s4_ledger = work / "s4_tampered_seal.jsonl"
        recs_4 = _build_real_seal_ledger(
            s4_ledger,
            count=5,
            caller_id="ZALINGEI-RELAY-01",
            commitment_prefix="s4",
            policy_sha256=policy_sha256,
        )
        recs_4[2]["result"] = {"node": "ZALINGEI-RELAY-01", "link_state": "BYPASSED"}
        recs_4[2]["seal_hash"] = "0" * 64
        s4_ledger.write_text(
            "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in recs_4) + "\n",
            encoding="utf-8",
        )
        rc4, rep4, dt4, err4 = _run_isr_cli(repo_root, s4_ledger)
        verdict_4 = rep4.get("verdict", "INVALID_ISR_OUTPUT") if rep4 else "INVALID_ISR_OUTPUT"
        types4 = {a.get("type") for a in (rep4 or {}).get("anomalies", [])}
        results.append(
            SiegeScenarioResult(
                scenario_id="SIEGE-04",
                title="Post-Blackout Seal Mutation",
                threat_model="Offline disk edit of sealed record without recomputing chain",
                injected_fault="Mutated result payload & zeroed seal_hash on seal_seq=2",
                enforcement_stage="CLI_ISR_GATE (CLI)",
                expected_posture="IMPOSSIBLE_CONTRADICTION (Exit 2)",
                observed_verdict=verdict_4,
                engine_exit_code=rc4,
                cli_exit_code=rc4,
                fail_closed_triggered=(rc4 == 2 and verdict_4 == "IMPOSSIBLE_CONTRADICTION"),
                latency_ms=dt4,
                evidence_hash=_sha256_bytes(s4_ledger.read_bytes())[:24],
                notes=err4 or f"types={sorted(types4)}",
            )
        )

        # SIEGE-05: Cross-Ledger Split-Brain Fork (Real analyze_ledger_pair)
        t0 = time.perf_counter()
        a_base = _build_real_seal_ledger(
            work / "a_base.jsonl",
            count=1,
            caller_id="RELAY-A",
            commitment_prefix="a",
            policy_sha256=policy_sha256,
        )
        b_base = _build_real_seal_ledger(
            work / "b_base.jsonl",
            count=1,
            caller_id="RELAY-B",
            commitment_prefix="b",
            policy_sha256=policy_sha256,
        )
        a_fork = _build_real_seal_ledger(
            work / "a_fork.jsonl",
            count=1,
            caller_id="RELAY-A",
            prev_seal=a_base[0]["seal_hash"],
            start_seq=1,
            commitment_prefix="afork",
            policy_sha256=policy_sha256,
        )
        b_fork = _build_real_seal_ledger(
            work / "b_fork.jsonl",
            count=1,
            caller_id="RELAY-B",
            prev_seal=a_base[0]["seal_hash"],
            start_seq=1,
            commitment_prefix="bfork",
            policy_sha256=policy_sha256,
        )
        b_fork[0]["result"] = {"node": "RELAY-B", "link_state": "HF_FALLBACK_FORK"}
        b_fork[0]["seal_hash"] = _compute_seal_hash(b_fork[0], prev_seal_hash=a_base[0]["seal_hash"], seal_seq=1)

        pair_rep = analyze_ledger_pair(a_base + a_fork, b_base + b_fork)
        dt5 = round((time.perf_counter() - t0) * 1000.0, 3)
        fork_ok = (
            pair_rep.get("cross_branch_verdict") == "IMPOSSIBLE_CONTRADICTION"
            and pair_rep.get("pair_verdict") == "IMPOSSIBLE_CONTRADICTION"
            and any(
                a.get("type") == "SPLIT_BRAIN_SEAL_FORK" and a.get("branch") == "CROSS"
                for a in pair_rep.get("anomalies", [])
            )
        )
        fork_digest = _sha256_bytes(_canonical_json(pair_rep))[:24]
        results.append(
            SiegeScenarioResult(
                scenario_id="SIEGE-05",
                title="Split-Brain Forked Prev-Hash",
                threat_model="Dual-relay partition committing divergent seal_seq=1 off shared parent",
                injected_fault="Concurrent branch A/B seals sharing prev_seal_hash",
                enforcement_stage="CROSS_LEDGER_ISR (in-proc)",
                expected_posture="SPLIT_BRAIN_SEAL_FORK (IMPOSSIBLE_CONTRADICTION)",
                observed_verdict=str(pair_rep.get("cross_branch_verdict", "UNKNOWN")),
                engine_exit_code=2 if fork_ok else 0,
                cli_exit_code=None,
                fail_closed_triggered=fork_ok,
                latency_ms=dt5,
                evidence_hash=fork_digest,
                notes=f"pair={pair_rep.get('pair_verdict')} cross_score={pair_rep.get('cross_branch_score')}",
            )
        )

    existing_tools = sorted(p.name for p in (repo_root / "tools").glob("*.py")) if (repo_root / "tools").is_dir() else []
    all_passed = all(r.fail_closed_triggered for r in results)

    reproducible_basis = [
        {
            "scenario_id": r.scenario_id,
            "enforcement_stage": r.enforcement_stage,
            "observed_verdict": r.observed_verdict,
            "fail_closed_triggered": r.fail_closed_triggered,
        }
        for r in results
    ]
    reproducible_verdict_hash = _sha256_bytes(_canonical_json(reproducible_basis))

    summary_payload = {
        "schema_version": "grid_siege_verdict.v3_bridge",
        "seal_engine_mode": SEAL_ENGINE_MODE,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "policy_sha256": policy_sha256,
        "bridge_seed_fp": bridge_seed_fp,
        "overall_status": "ALL_SIEGE_INVARIANTS_HELD" if all_passed else "SIEGE_FAILURE",
        "scenarios_total": len(results),
        "scenarios_passed": sum(1 for r in results if r.fail_closed_triggered),
        "bypass_attempts_succeeded": sum(1 for r in results if not r.fail_closed_triggered),
        "detected_repo_modules": len(existing_tools),
        "reproducible_verdict_hash": reproducible_verdict_hash,
        "scenarios": [asdict(r) for r in results],
    }
    summary_payload["verdict_hash"] = _sha256_bytes(_canonical_json(summary_payload))
    return summary_payload


def render_html_dashboard(report: dict[str, Any], out_html: Path) -> None:
    rows_html = []
    max_lat = max((s["latency_ms"] for s in report["scenarios"]), default=1.0) or 1.0
    for s in report["scenarios"]:
        ok = s["fail_closed_triggered"]
        badge_cls = "badge-pass" if ok else "badge-fail"
        badge_txt = "FAIL-CLOSED HELD" if ok else "BREACH"
        bar_pct = min(100, max(8, int((s["latency_ms"] / max_lat) * 100)))
        cli_label = f"cli_rc={s['cli_exit_code']}" if s["cli_exit_code"] is not None else "in-proc"
        rows_html.append(
            f"""
            <tr>
              <td><strong>{html.escape(s['scenario_id'])}</strong><br><span class="muted">{html.escape(s['title'])}</span></td>
              <td>{html.escape(s['threat_model'])}<br><span class="code-inline">{html.escape(s['injected_fault'])}</span></td>
              <td><span class="badge {badge_cls}">{badge_txt}</span><br><span class="muted">{html.escape(s['observed_verdict'])} (rc={s['engine_exit_code']}, {html.escape(cli_label)})</span></td>
              <td>
                <div>{s['latency_ms']:.3f} ms <span class="muted">[{html.escape(s['enforcement_stage'])}]</span></div>
                <div class="bar-bg"><div class="bar-fill" style="width:{bar_pct}%"></div></div>
              </td>
              <td class="mono small">{html.escape(s['notes'])}<br><span class="hash-tag">SHA:{html.escape(s['evidence_hash'])}</span></td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HAI Lab — BLACKOUT-GATE Bridge Verdict</title>
<style>
  :root {{ --bg:#0b0f17; --panel:#121826; --border:#232d42; --text:#e6edf7; --muted:#8b9bb4; --green:#10b981; --red:#ef4444; --amber:#f59e0b; --cyan:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif; }}
  .container {{ max-width:1220px; margin:0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:22px; }}
  .title {{ font-size:24px; font-weight:700; margin:0 0 6px 0; }}
  .subtitle {{ color:var(--muted); font-size:14px; margin:0; }}
  .status-pill {{ background:rgba(16,185,129,0.14); color:var(--green); border:1px solid rgba(16,185,129,0.45); padding:8px 14px; border-radius:999px; font-weight:700; font-size:13px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin-bottom:22px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }}
  .card-label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.7px; }}
  .card-val {{ font-size:24px; font-weight:700; margin-top:6px; color:var(--cyan); }}
  .card-val.green {{ color:var(--green); }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
  th, td {{ text-align:left; padding:14px 16px; border-bottom:1px solid var(--border); vertical-align:top; font-size:13.5px; }}
  th {{ background:#161f30; color:var(--muted); font-size:12px; text-transform:uppercase; }}
  .badge {{ display:inline-block; padding:3px 9px; border-radius:6px; font-size:11.5px; font-weight:700; margin-bottom:4px; }}
  .badge-pass {{ background:rgba(16,185,129,0.16); color:var(--green); border:1px solid rgba(16,185,129,0.4); }}
  .badge-fail {{ background:rgba(239,68,68,0.16); color:var(--red); border:1px solid rgba(239,68,68,0.4); }}
  .muted {{ color:var(--muted); font-size:12.5px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
  .small {{ font-size:12px; }}
  .code-inline {{ display:inline-block; margin-top:4px; color:var(--amber); font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }}
  .hash-tag {{ display:inline-block; margin-top:5px; color:var(--cyan); font-size:11.5px; }}
  .bar-bg {{ width:100%; height:6px; background:#1e293b; border-radius:99px; margin-top:6px; overflow:hidden; }}
  .bar-fill {{ height:100%; background:linear-gradient(90deg,#38bdf8,#10b981); }}
  .receipt {{ margin-top:20px; background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; font-size:12.5px; line-height:1.7; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1 class="title">HAI Lab // BLACKOUT-GATE Bridge Verdict</h1>
      <p class="subtitle">Real ISR &amp; Seal Chain Verification Across Degraded Infrastructure Scenarios</p>
    </div>
    <div class="status-pill">{html.escape(report['overall_status'])}</div>
  </div>
  <div class="grid">
    <div class="card"><div class="card-label">Siege Scenarios Passed</div><div class="card-val green">{report['scenarios_passed']} / {report['scenarios_total']}</div></div>
    <div class="card"><div class="card-label">Bypass Attempts Succeeded</div><div class="card-val green">{report['bypass_attempts_succeeded']}</div></div>
    <div class="card"><div class="card-label">Seal Engine Mode</div><div class="card-val mono" style="font-size:18px;">{html.escape(report['seal_engine_mode'])}</div></div>
    <div class="card"><div class="card-label">Bridge Seed FP</div><div class="card-val mono" style="font-size:18px;">{html.escape(report['bridge_seed_fp'])}</div></div>
  </div>
  <table>
    <thead>
      <tr><th>Scenario</th><th>Threat &amp; Injected Fault</th><th>Engine Verdict</th><th>Latency &amp; Mode</th><th>Forensic Trace</th></tr>
    </thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
  <div class="receipt mono">
    <div><strong>SEAL_ENGINE_MODE:</strong> {html.escape(report['seal_engine_mode'])}</div>
    <div><strong>POLICY_SHA256:</strong> {html.escape(report['policy_sha256'])}</div>
    <div><strong>TIMESTAMP_UTC:</strong> {html.escape(report['timestamp_utc'])}</div>
    <div><strong>REPRODUCIBLE_VERDICT_HASH:</strong> {html.escape(report['reproducible_verdict_hash'])}</div>
    <div><strong>VERDICT_HASH:</strong> {html.escape(report['verdict_hash'])}</div>
  </div>
</div>
</body>
</html>
"""
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(doc, encoding="utf-8")


def write_manifest(paths: list[Path], manifest_path: Path) -> None:
    manifest_dir = manifest_path.resolve().parent
    entries = []
    for p in paths:
        rel = os.path.relpath(p.resolve(), start=manifest_dir)
        entries.append(f"{_sha256_bytes(p.read_bytes())}  {rel}")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text("\n".join(entries) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run BLACKOUT-GATE bridged to real ISR engine.")
    parser.add_argument("--seed", type=int, default=20261222, help="Deterministic bridge seed label.")
    parser.add_argument("--policy-sha256", type=str, default="pol-grid-v1", help="Policy digest label for test ledger.")
    parser.add_argument("--json-out", type=Path, default=None, help="Output JSON report path.")
    parser.add_argument("--html-out", type=Path, default=None, help="Output HTML dashboard path.")
    parser.add_argument("--manifest-out", type=Path, default=None, help="Output SHA-256 manifest path.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    reports_dir = REPO_ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    json_path = args.json_out or (reports_dir / "grid_siege_verdict.json")
    html_path = args.html_out or (reports_dir / "grid_siege_verdict.html")
    manifest_path = args.manifest_out or (reports_dir / "manifest.sha256")

    json_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    report = run_siege_simulation(REPO_ROOT, seed=args.seed, policy_sha256=args.policy_sha256)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    render_html_dashboard(report, html_path)
    write_manifest([json_path, html_path], manifest_path)

    print(f"GRID_SIEGE_STATUS={report['overall_status']}")
    print(f"GRID_SIEGE_SEAL_ENGINE_MODE={report['seal_engine_mode']}")
    print(f"GRID_SIEGE_PASSED={report['scenarios_passed']}/{report['scenarios_total']}")
    print(f"GRID_SIEGE_REPRODUCIBLE_HASH={report['reproducible_verdict_hash']}")
    print(f"GRID_SIEGE_VERDICT_HASH={report['verdict_hash']}")
    print(f"DASHBOARD_HTML={html_path}")
    print(f"MANIFEST_SHA256={manifest_path}")
    return 0 if report["bypass_attempts_succeeded"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
