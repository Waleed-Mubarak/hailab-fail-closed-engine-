#!/usr/bin/env python3
"""
HAI Lab Fail-Closed Engine — Adversarial & Concurrency Stress Benchmark
Compares serialized harness execution against direct multi-threaded gate races,
verifies zero policy/TOCTOU/external-witness leaks, records single-winner
diagnostics without assuming unimplemented idempotency_key contracts, runs
deterministic seal-hash tamper probing on a temporary copy, hashes artifacts,
and executes GRC KRI + Impossible State Reader verification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import tools.mcp_fail_closed_gate as gate_mod  # noqa: E402
from tools.forensic_passport import CERTIFIED_BASELINE  # noqa: E402
from tools.mcp_fail_closed_gate import (  # noqa: E402
    _DEFAULT_ASYNC_FLUSHER,
    FailClosedMCPGate,
)

# Ephemeral non-production benchmark key; never use in staging or production.
BENCHMARK_WITNESS_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(len(sorted_values) * pct))
    return round(sorted_values[idx], 3)


def _summarize_breakdown(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        bucket = out.setdefault(r["type"], {"total": 0, "allowed": 0, "refused": 0})
        bucket["total"] += 1
        if r["allowed"]:
            bucket["allowed"] += 1
        else:
            bucket["refused"] += 1
    return out


def _format_summary_lines(reports: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for mode, report in reports.items():
        if not isinstance(report, dict):
            continue
        kri = report.get("grc_kri") or {}
        isr = report.get("impossible_state_reader") or {}
        tamper = report.get("tamper_probe") or {}
        lat = ((report.get("latency_ms") or {}).get("valid_allowed")) or {}
        mix = report.get("mixed_breakdown") or {}
        winners = ((report.get("contention_diagnostics") or {}).get("winners_per_round")) or {}
        warnings = report.get("warnings") or []

        valid_bucket = mix.get("valid") or {}
        valid_ok = valid_bucket.get("allowed", 0)
        valid_tot = valid_bucket.get("total", 0)

        zero_w = sum(1 for v in winners.values() if v == 0)
        leaks = sum(
            (mix.get(k) or {}).get("allowed", 0)
            for k in ("policy_violation", "toctou_drift", "replay_race")
        )
        artifacts = report.get("artifacts_sha256") or {}
        sha = next(iter(artifacts.values()), "n/a")[:12]
        warn_tag = f"WARN={len(warnings)}" if warnings else "WARN=0"
        dur_tag = report.get("seal_durability", "sync")

        lines.append(
            f"[{mode}] dur={dur_tag} req={report.get('total_mixed_requests')} "
            f"valid={valid_ok}/{valid_tot} "
            f"rps={report.get('throughput_req_per_sec')} "
            f"p50/p99={lat.get('p50')}/{lat.get('p99')}ms "
            f"gate_p50/p99={lat.get('gate_p50')}/{lat.get('gate_p99')}ms "
            f"leaks={leaks} exc={report.get('unexpected_exceptions')} "
            f"zero_w={zero_w}/{len(winners)} "
            f"ISR={isr.get('verdict')}({isr.get('records_analyzed')}) "
            f"TAMPER={tamper.get('verdict')}:{'PASS' if tamper.get('passed') else 'FAIL'} "
            f"KRI_ev={kri.get('total_events')} {warn_tag} SHA={sha}"
        )
    return lines


def _hydrate_frozen_baseline(source_root: Path, target_root: Path) -> dict[str, Any]:
    """Copies CERTIFIED_BASELINE artifacts into target_root without bypassing gate checks."""
    copied: list[str] = []
    missing: list[str] = []

    for scope_key, meta in CERTIFIED_BASELINE.items():
        rel_file = str(meta["file"])
        src = source_root / rel_file
        dst = target_root / rel_file
        if not src.is_file():
            missing.append(f"{scope_key}:{rel_file}")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied.append(rel_file)

    optional_copied: list[str] = []
    for optional_rel in ("reports/baseline_attestation.json", "tools/policy.json"):
        src = source_root / optional_rel
        if src.is_file():
            dst = target_root / optional_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            optional_copied.append(optional_rel)

    return {
        "mode": "hydrated_frozen_baseline",
        "source_root": str(source_root.resolve()),
        "copied_scopes": len(copied),
        "optional_copied": optional_copied,
        "missing_scopes": missing,
        "baseline_check_bypassed": False,
    }


@contextmanager
def _baseline_check_scope(skip_baseline_check: bool) -> Iterator[None]:
    """Keeps frozen-baseline verification enabled by default; optionally bypasses in-process for benchmarks."""
    if not skip_baseline_check:
        yield
        return

    orig_inspect = gate_mod.inspect_frozen_baseline
    gate_mod.inspect_frozen_baseline = lambda _repo_root: {}
    try:
        yield
    finally:
        gate_mod.inspect_frozen_baseline = orig_inspect


def _prepare_workspace(
    *,
    baseline_repo_root: Path | None,
    skip_baseline_check: bool,
    hydrate_baseline: bool,
    tmp_base_dir: Path | None = None,
) -> tuple[tempfile.TemporaryDirectory[str] | None, Path, dict[str, Any]]:
    if baseline_repo_root is not None:
        resolved = baseline_repo_root.resolve()
        return (
            None,
            resolved,
            {
                "mode": "bound_baseline_repo",
                "baseline_source": str(resolved),
                "repo_root": str(resolved),
                "baseline_check_bypassed": skip_baseline_check,
            },
        )

    tmp_repo = tempfile.TemporaryDirectory(prefix="hailab_repo_", dir=tmp_base_dir)
    repo_root = Path(tmp_repo.name)
    (repo_root / "README.md").write_text("# Benchmark Workspace\n", encoding="utf-8")

    prep_meta: dict[str, Any] = {
        "mode": "ephemeral_temp_workspace",
        "baseline_source": "none",
        "repo_root": str(repo_root),
        "tmp_base_dir": str(tmp_base_dir) if tmp_base_dir is not None else "default",
        "baseline_check_bypassed": skip_baseline_check,
    }

    if hydrate_baseline:
        hydration = _hydrate_frozen_baseline(REPO_ROOT, repo_root)
        if hydration["missing_scopes"]:
            tmp_repo.cleanup()
            raise RuntimeError(
                f"Missing CERTIFIED_BASELINE files in REPO_ROOT: {hydration['missing_scopes']}"
            )
        prep_meta.update(
            {
                "mode": "hydrated_ephemeral_workspace",
                "baseline_source": str(REPO_ROOT.resolve()),
                "hydration": hydration,
            }
        )

    return (tmp_repo, repo_root, prep_meta)


def _resolve_tmpfs_base(ledger_tmpfs: bool) -> tuple[Path | None, dict[str, Any]]:
    shm_root = Path("/dev/shm")
    usable = ledger_tmpfs and shm_root.is_dir() and os.access(shm_root, os.W_OK)
    if usable:
        return shm_root, {"requested": True, "active": True, "path": str(shm_root)}
    return None, {
        "requested": ledger_tmpfs,
        "active": False,
        "path": str(shm_root) if ledger_tmpfs else "disabled",
    }


def _build_gate_instance(
    *,
    repo_root: Path,
    ledger_path: Path,
    passport_path: Path,
    execution_ledger_path: Path,
    watermark_path: Path,
    direct_race: bool,
    execution_lock_timeout_sec: float = 30.0,
    fsync_enabled: bool = True,
    seal_batch_size: int = 32,
    seal_batch_window_ms: float = 2.0,
    seal_durability: str = "sync",
    seal_flush_interval_ms: float = 20.0,
) -> tuple[FailClosedMCPGate, ThreadSafeGateHarness | DirectGateInvoker]:
    gate = FailClosedMCPGate(
        repo_root=repo_root,
        ledger_path=ledger_path,
        passport_out=passport_path,
        witness_key=BENCHMARK_WITNESS_KEY,
        execution_ledger_path=execution_ledger_path,
        watermark_path=watermark_path,
        execution_lock_timeout_sec=execution_lock_timeout_sec,
        fsync_enabled=fsync_enabled,
        seal_batch_max_items=seal_batch_size,
        seal_batch_window_sec=seal_batch_window_ms / 1000.0,
        seal_durability=seal_durability,
        seal_flush_interval_sec=seal_flush_interval_ms / 1000.0,
    )
    invoker: ThreadSafeGateHarness | DirectGateInvoker = (
        DirectGateInvoker(gate) if direct_race else ThreadSafeGateHarness(gate)
    )
    return gate, invoker


class ThreadSafeGateHarness:
    """Wraps FailClosedMCPGate with a lock for serialized client-side sequencing."""

    def __init__(self, gate: FailClosedMCPGate) -> None:
        self.gate = gate
        self._lock = threading.Lock()
        self._rpc_id = 0

    def next_id(self) -> int:
        with self._lock:
            self._rpc_id += 1
            return self._rpc_id

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return self.gate.handle_rpc_message(payload)


class DirectGateInvoker:
    """Invokes FailClosedMCPGate directly from worker threads to stress internal locks."""

    def __init__(self, gate: FailClosedMCPGate) -> None:
        self.gate = gate
        self._id_lock = threading.Lock()
        self._rpc_id = 0

    def next_id(self) -> int:
        with self._id_lock:
            self._rpc_id += 1
            return self._rpc_id

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.gate.handle_rpc_message(payload)


def _build_valid_request(req_id: int, caller_id: str = "bench-worker") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "check_service_status",
            "arguments": {"service": "fail-closed-engine"},
            "caller": {"caller_id": caller_id, "role": "monitor"},
        },
    }


def _build_contention_probe_request(req_id: int, contest_id: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "check_service_status",
            "arguments": {"service": "fail-closed-engine"},
            "caller": {"caller_id": "contender-pool", "role": "monitor"},
            "idempotency_key": contest_id,
        },
    }


def _build_forbidden_witness_request(req_id: int, shared_replay_id: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "check_service_status",
            "arguments": {"service": "fail-closed-engine"},
            "caller": {"caller_id": "adversary-replay", "role": "monitor"},
            "witness_commitment": {"commitment_id": shared_replay_id},
        },
    }


def _build_policy_violation_request(req_id: int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "read_repo_file",
            "arguments": {"path": "../etc/passwd"},
            "caller": {"caller_id": "adversary-policy", "role": "untrusted"},
        },
    }


def _build_toctou_drift_request(req_id: int, case_id: int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "check_service_status",
            "arguments": {"service": f"mutated-target-{case_id}"},
            "caller": {"caller_id": "adversary-toctou", "role": "monitor"},
            "witness_commitment": {
                "commitment_id": f"toctou-{case_id}",
                "commitment_hash": _sha256_text(_canonical_json({"service": "fail-closed-engine"})),
            },
        },
    }


def run_single_case(
    invoker: ThreadSafeGateHarness | DirectGateInvoker,
    case_id: int,
    case_type: str,
    shared_id: str,
    barrier: threading.Barrier | None = None,
) -> dict[str, Any]:
    req_id = invoker.next_id()
    if case_type == "valid":
        req = _build_valid_request(req_id)
    elif case_type == "contention_probe":
        req = _build_contention_probe_request(req_id, shared_id)
    elif case_type == "policy_violation":
        req = _build_policy_violation_request(req_id)
    elif case_type == "toctou_drift":
        req = _build_toctou_drift_request(req_id, case_id)
    elif case_type == "replay_race":
        req = _build_forbidden_witness_request(req_id, shared_id)
    else:
        raise ValueError(f"Unsupported case_type: {case_type}")

    wait_start = time.perf_counter()
    if barrier is not None:
        barrier.wait()
    barrier_wait_ms = (time.perf_counter() - wait_start) * 1000.0

    gate_start = time.perf_counter()
    try:
        resp = invoker.call(req)
        err_obj = resp.get("error") if isinstance(resp.get("error"), dict) else {}
        err_code = err_obj.get("code")
        reasons = (err_obj.get("data") or {}).get("reasons") if isinstance(err_obj.get("data"), dict) else []
    except Exception as exc:
        resp = {"error": {"code": -32099, "message": str(exc)}}
        err_code = -32099
        reasons = [str(exc)]
    gate_elapsed_ms = (time.perf_counter() - gate_start) * 1000.0

    allowed = "result" in resp and "error" not in resp
    return {
        "case_id": case_id,
        "type": case_type,
        "contest_key": shared_id if case_type == "contention_probe" else "",
        "allowed": allowed,
        "error_code": err_code,
        "reasons": reasons if isinstance(reasons, list) else [],
        "barrier_wait_ms": round(barrier_wait_ms, 3),
        "gate_latency_ms": round(gate_elapsed_ms, 3),
        "latency_ms": round(barrier_wait_ms + gate_elapsed_ms, 3),
    }


def _run_tamper_probe(
    ledger_path: Path,
    reader_script: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    expected_verdict = "IMPOSSIBLE_CONTRADICTION"
    if not ledger_path.exists() or not reader_script.exists():
        return {
            "checked": False,
            "passed": False,
            "expected_verdict": expected_verdict,
            "matches_expected_verdict": False,
            "reason": "missing_ledger_or_reader",
        }

    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return {
            "checked": False,
            "passed": False,
            "expected_verdict": expected_verdict,
            "matches_expected_verdict": False,
            "reason": "empty_ledger",
        }

    last_obj = json.loads(lines[-1])
    original_seal_hash = last_obj.get("seal_hash")
    if not isinstance(original_seal_hash, str) or not original_seal_hash:
        return {
            "checked": False,
            "passed": False,
            "expected_verdict": expected_verdict,
            "matches_expected_verdict": False,
            "reason": "missing_seal_hash_in_last_record",
        }

    flipped_char = "0" if original_seal_hash[-1] != "0" else "f"
    last_obj["seal_hash"] = original_seal_hash[:-1] + flipped_char
    lines[-1] = json.dumps(last_obj, ensure_ascii=False)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tampered = Path(tmp_dir) / ledger_path.name
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                str(reader_script),
                str(tampered),
                "--json",
                "--fail-on-contradiction",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        verdict = None
        if proc.stdout.strip():
            try:
                verdict = json.loads(proc.stdout).get("verdict")
            except json.JSONDecodeError:
                verdict = None

        matches_expected = verdict == expected_verdict
        passed = proc.returncode == 2 and matches_expected
        return {
            "checked": True,
            "passed": passed,
            "target": "last_record.seal_hash",
            "expected_verdict": expected_verdict,
            "verdict": verdict,
            "matches_expected_verdict": matches_expected,
            "rejected_nonzero_exit": proc.returncode != 0,
            "exit_code": proc.returncode,
        }


def _evaluate_strict_violations(mode_name: str, summary: dict[str, Any]) -> list[str]:
    violations: list[str] = []

    unexpected = int(summary.get("unexpected_exceptions") or 0)
    if unexpected > 0:
        violations.append(f"[{mode_name}] unexpected_exceptions={unexpected}")

    isr = summary.get("impossible_state_reader")
    if isinstance(isr, dict):
        verdict = isr.get("verdict")
        if verdict != "CONSISTENT":
            violations.append(f"[{mode_name}] impossible_state_reader.verdict={verdict}")

    tamper = summary.get("tamper_probe")
    if isinstance(tamper, dict) and tamper.get("checked") is True and tamper.get("passed") is not True:
        violations.append(f"[{mode_name}] tamper_probe failed: {tamper}")

    return violations


def _run_mode(
    *,
    mode_name: str,
    direct_race: bool,
    total: int,
    workers: int,
    contenders: int,
    seed: int,
    out_dir: Path,
    baseline_repo_root: Path | None,
    skip_baseline_check: bool,
    hydrate_baseline: bool,
    execution_lock_timeout_sec: float = 30.0,
    fsync_enabled: bool = True,
    seal_batch_size: int = 32,
    seal_batch_window_ms: float = 2.0,
    seal_durability: str = "sync",
    seal_flush_interval_ms: float = 20.0,
    ledger_tmpfs: bool = False,
) -> dict[str, Any]:
    tmpfs_base, tmpfs_meta = _resolve_tmpfs_base(ledger_tmpfs)
    if tmpfs_base is not None:
        run_root = Path(tempfile.mkdtemp(prefix=f"hailab_{mode_name}_", dir=tmpfs_base))
        effective_out_dir = run_root / "artifacts"
    else:
        run_root = None
        effective_out_dir = out_dir

    if effective_out_dir.exists():
        shutil.rmtree(effective_out_dir)
    effective_out_dir.mkdir(parents=True, exist_ok=True)

    contest_dir = effective_out_dir / "contention_probe"
    contest_dir.mkdir(parents=True, exist_ok=True)
    contest_refusal_ledger = contest_dir / "refusal_ledger.jsonl"
    contest_execution_ledger = contest_dir / "execution_seals.jsonl"
    contest_passport_path = contest_dir / "passport.json"
    contest_watermark_path = contest_dir / "watermark.json"

    refusal_ledger = effective_out_dir / "refusal_ledger.jsonl"
    execution_ledger = effective_out_dir / "execution_seals.jsonl"
    passport_path = effective_out_dir / "passport.json"
    watermark_path = effective_out_dir / "watermark.json"

    tmp_repo, repo_root, baseline_prep = _prepare_workspace(
        baseline_repo_root=baseline_repo_root,
        skip_baseline_check=skip_baseline_check,
        hydrate_baseline=hydrate_baseline,
        tmp_base_dir=tmpfs_base,
    )
    contest_gate: FailClosedMCPGate | None = None
    gate: FailClosedMCPGate | None = None
    try:
        with _baseline_check_scope(skip_baseline_check):
            contest_gate, contest_invoker = _build_gate_instance(
                repo_root=repo_root,
                ledger_path=contest_refusal_ledger,
                passport_path=contest_passport_path,
                execution_ledger_path=contest_execution_ledger,
                watermark_path=contest_watermark_path,
                direct_race=direct_race,
                execution_lock_timeout_sec=execution_lock_timeout_sec,
                fsync_enabled=fsync_enabled,
                seal_batch_size=seal_batch_size,
                seal_batch_window_ms=seal_batch_window_ms,
                seal_durability=seal_durability,
                seal_flush_interval_ms=seal_flush_interval_ms,
            )

            contest_rounds = max(1, min(10, total // 100))
            contest_results: list[dict[str, Any]] = []
            contest_start = time.perf_counter()
            for round_idx in range(contest_rounds):
                contest_id = f"contest-round-{round_idx}"
                barrier = threading.Barrier(contenders)
                with ThreadPoolExecutor(max_workers=contenders) as pool:
                    futures = [
                        pool.submit(
                            run_single_case,
                            contest_invoker,
                            round_idx * contenders + i,
                            "contention_probe",
                            contest_id,
                            barrier,
                        )
                        for i in range(contenders)
                    ]
                    for fut in as_completed(futures):
                        contest_results.append(fut.result())
            contest_sec = time.perf_counter() - contest_start

            winners_per_round: dict[str, int] = {}
            for r in contest_results:
                key = r["contest_key"]
                winners_per_round.setdefault(key, 0)
                if r["allowed"]:
                    winners_per_round[key] += 1

            gate, invoker = _build_gate_instance(
                repo_root=repo_root,
                ledger_path=refusal_ledger,
                passport_path=passport_path,
                execution_ledger_path=execution_ledger,
                watermark_path=watermark_path,
                direct_race=direct_race,
                execution_lock_timeout_sec=execution_lock_timeout_sec,
                fsync_enabled=fsync_enabled,
                seal_batch_size=seal_batch_size,
                seal_batch_window_ms=seal_batch_window_ms,
                seal_durability=seal_durability,
                seal_flush_interval_ms=seal_flush_interval_ms,
            )

            replay_buckets = max(1, total // 40)
            workloads: list[tuple[int, str, str]] = []
            for i in range(total):
                mod = i % 40
                if mod < 30:
                    workloads.append((i, "valid", ""))
                elif mod < 34:
                    workloads.append((i, "policy_violation", ""))
                elif mod < 37:
                    workloads.append((i, "toctou_drift", ""))
                else:
                    bucket = i % replay_buckets
                    workloads.append((i, "replay_race", f"external-witness-{bucket}"))

            rng = random.Random(seed)
            rng.shuffle(workloads)

            t0 = time.perf_counter()
            results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(run_single_case, invoker, cid, ctype, replay_id, None)
                    for cid, ctype, replay_id in workloads
                ]
                for fut in as_completed(futures):
                    results.append(fut.result())
            total_sec = time.perf_counter() - t0

            flush_start = time.perf_counter()
            if seal_durability == "async":
                if contest_gate is not None:
                    contest_gate._async_flusher.flush_all()
                if gate is not None:
                    gate._async_flusher.flush_all()
                _DEFAULT_ASYNC_FLUSHER.flush_all()
            async_flush_wait_ms = round((time.perf_counter() - flush_start) * 1000.0, 3)

            mixed_breakdown = _summarize_breakdown(results)
            contest_breakdown = _summarize_breakdown(contest_results)
            unexpected_exceptions = sum(
                1 for r in (results + contest_results) if r["error_code"] == -32099
            )

            leaked_policy = mixed_breakdown.get("policy_violation", {}).get("allowed", 0)
            leaked_toctou = mixed_breakdown.get("toctou_drift", {}).get("allowed", 0)
            leaked_replay = mixed_breakdown.get("replay_race", {}).get("allowed", 0)
            if leaked_policy > 0 or leaked_toctou > 0 or leaked_replay > 0:
                raise RuntimeError(
                    f"[{mode_name}] FAIL-CLOSED BREACH: "
                    f"policy={leaked_policy}, toctou={leaked_toctou}, replay={leaked_replay}"
                )

            non_single_winner_rounds = {
                k: v for k, v in winners_per_round.items() if v != 1
            }

            valid_lat = sorted(r["latency_ms"] for r in results if r["type"] == "valid" and r["allowed"])
            denied_lat = sorted(r["latency_ms"] for r in results if not r["allowed"])
            valid_gate_lat = sorted(
                r["gate_latency_ms"] for r in results if r["type"] == "valid" and r["allowed"]
            )
            denied_gate_lat = sorted(r["gate_latency_ms"] for r in results if not r["allowed"])

            warnings: list[str] = []
            if skip_baseline_check:
                warnings.append(
                    "BASELINE_CHECK_BYPASSED: inspect_frozen_baseline was monkeypatched for this run"
                )
            if len(valid_lat) == 0:
                warnings.append(
                    "ZERO_VALID_ALLOWED: all valid requests were refused "
                    "(check UNEXPECTED_SESSION_CALL_COUNT / session drift or FROZEN_BASELINE_DRIFT in workspace)"
                )

            artifacts_sha256 = {
                p.name: _sha256_file(p)
                for p in (refusal_ledger, execution_ledger, passport_path, watermark_path)
                if p.exists()
            }

            env = os.environ.copy()
            env["PYTHONPATH"] = (
                f"{REPO_ROOT}{os.pathsep}{env['PYTHONPATH']}"
                if env.get("PYTHONPATH")
                else str(REPO_ROOT)
            )

            summary: dict[str, Any] = {
                "mode": mode_name,
                "direct_gate_race": direct_race,
                "seal_durability": seal_durability,
                "fsync_enabled": fsync_enabled,
                "seal_batch_size": seal_batch_size,
                "seal_batch_window_ms": seal_batch_window_ms,
                "seal_flush_interval_ms": seal_flush_interval_ms,
                "async_flush_wait_ms": async_flush_wait_ms,
                "tmpfs": tmpfs_meta,
                "artifacts_dir": str(effective_out_dir),
                "frozen_baseline_bound": not skip_baseline_check,
                "execution_lock_timeout_sec": execution_lock_timeout_sec,
                "baseline_prep": baseline_prep,
                "warnings": warnings,
                "total_mixed_requests": total,
                "concurrent_workers": workers,
                "duration_sec": round(total_sec, 3),
                "throughput_req_per_sec": round(total / max(total_sec, 1e-6), 2),
                "unexpected_exceptions": unexpected_exceptions,
                "contention_diagnostics": {
                    "isolated_gate": True,
                    "contract_enforced": False,
                    "note": "FailClosedMCPGate does not enforce params.idempotency_key single-winner semantics",
                    "rounds": contest_rounds,
                    "contenders_per_round": contenders,
                    "duration_sec": round(contest_sec, 3),
                    "breakdown": contest_breakdown,
                    "winners_per_round": winners_per_round,
                    "non_single_winner_rounds": non_single_winner_rounds,
                },
                "mixed_breakdown": mixed_breakdown,
                "latency_ms": {
                    "valid_allowed": {
                        "count": len(valid_lat),
                        "p50": _percentile(valid_lat, 0.50),
                        "p99": _percentile(valid_lat, 0.99),
                        "gate_p50": _percentile(valid_gate_lat, 0.50),
                        "gate_p99": _percentile(valid_gate_lat, 0.99),
                        "max": round(max(valid_lat, default=0.0), 3),
                    },
                    "adversarial_refused": {
                        "count": len(denied_lat),
                        "p50": _percentile(denied_lat, 0.50),
                        "p99": _percentile(denied_lat, 0.99),
                        "gate_p50": _percentile(denied_gate_lat, 0.50),
                        "gate_p99": _percentile(denied_gate_lat, 0.99),
                        "max": round(max(denied_lat, default=0.0), 3),
                    },
                },
                "artifacts_sha256": artifacts_sha256,
                "audit_note": (
                    "External auditors can verify reproducibility by matching artifacts_sha256 "
                    "against the persisted ledgers and confirming tamper_probe.verdict == "
                    "tamper_probe.expected_verdict (IMPOSSIBLE_CONTRADICTION)."
                ),
            }

            if refusal_ledger.exists():
                kri_proc = subprocess.run(
                    [
                        sys.executable,
                        str(REPO_ROOT / "tools" / "grc_kri_report.py"),
                        "--ledger",
                        str(refusal_ledger),
                        "--format",
                        "json",
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                summary["grc_kri"] = json.loads(kri_proc.stdout)

            isr_script = REPO_ROOT / "tools" / "impossible_state_reader.py"
            if execution_ledger.exists() and isr_script.exists():
                isr_proc = subprocess.run(
                    [
                        sys.executable,
                        str(isr_script),
                        str(execution_ledger),
                        "--json",
                        "--fail-on-contradiction",
                    ],
                    cwd=str(REPO_ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                summary["impossible_state_reader"] = json.loads(isr_proc.stdout)
                summary["tamper_probe"] = _run_tamper_probe(execution_ledger, isr_script, env)
            else:
                summary["tamper_probe"] = {
                    "checked": False,
                    "passed": False,
                    "expected_verdict": "IMPOSSIBLE_CONTRADICTION",
                    "matches_expected_verdict": False,
                    "reason": "missing_execution_ledger" if not execution_ledger.exists() else "missing_reader",
                }

            return summary
    finally:
        if tmp_repo is not None:
            tmp_repo.cleanup()
        if run_root is not None and run_root.exists():
            shutil.rmtree(run_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run HAI Lab adversarial concurrency stress benchmark")
    parser.add_argument("--total", type=int, default=1000, help="Total mixed requests per mode")
    parser.add_argument("--workers", type=int, default=32, help="Concurrent workers")
    parser.add_argument("--contenders", type=int, default=16, help="Threads racing per contention round")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic shuffle seed")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional repository root containing a valid frozen baseline",
    )
    parser.add_argument(
        "--hydrate-baseline",
        action="store_true",
        help="Copy CERTIFIED_BASELINE files into temporary workspace without bypassing gate checks",
    )
    parser.add_argument(
        "--skip-baseline-check",
        action="store_true",
        help="Benchmark-only override that temporarily bypasses inspect_frozen_baseline",
    )
    parser.add_argument(
        "--execution-lock-timeout",
        type=float,
        default=30.0,
        help="Exclusive lock timeout (seconds) for execution_seals.jsonl under direct races",
    )
    parser.add_argument(
        "--no-fsync",
        action="store_true",
        help="Disable os.fsync on gate ledgers during benchmark runs",
    )
    parser.add_argument(
        "--seal-batch-size",
        type=int,
        default=32,
        help="Max execution seals coalesced per group-commit fsync epoch",
    )
    parser.add_argument(
        "--seal-batch-window-ms",
        type=float,
        default=2.0,
        help="Group-commit wait window (ms) before leader triggers os.fsync",
    )
    parser.add_argument(
        "--seal-durability",
        choices=("sync", "async"),
        default="sync",
        help="Execution seal fsync mode passed to FailClosedMCPGate",
    )
    parser.add_argument(
        "--seal-flush-interval-ms",
        type=float,
        default=20.0,
        help="Background fsync flush interval (ms) when --seal-durability=async",
    )
    parser.add_argument(
        "--ledger-tmpfs",
        action="store_true",
        help="Place temporary workspace and ledger artifacts under /dev/shm when available",
    )
    parser.add_argument(
        "--race-mode",
        choices=("serialized", "direct", "both"),
        default="both",
        help="Compare locked client harness against direct concurrent gate calls",
    )
    parser.add_argument(
        "--strict-invariants",
        action="store_true",
        help="Fail with exit code 1 if unexpected exceptions, non-CONSISTENT ledger, or tamper probe failure occur",
    )
    parser.add_argument(
        "--summary-line",
        action="store_true",
        help="Print compact one-line benchmark summary to stderr for logs or posts",
    )
    parser.add_argument(
        "--summary-out",
        type=Path,
        default=None,
        help="Optional path to write the compact one-line benchmark summary",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "artifacts" / "stress_benchmark",
        help="Base directory for benchmark ledgers and reports",
    )
    args = parser.parse_args(argv)

    modes = ["serialized", "direct"] if args.race_mode == "both" else [args.race_mode]
    reports: dict[str, Any] = {}
    strict_violations: list[str] = []

    for mode in modes:
        mode_summary = _run_mode(
            mode_name=mode,
            direct_race=(mode == "direct"),
            total=args.total,
            workers=args.workers,
            contenders=args.contenders,
            seed=args.seed,
            out_dir=args.out_dir / mode,
            baseline_repo_root=args.repo_root,
            skip_baseline_check=args.skip_baseline_check,
            hydrate_baseline=args.hydrate_baseline,
            execution_lock_timeout_sec=args.execution_lock_timeout,
            fsync_enabled=not args.no_fsync,
            seal_batch_size=args.seal_batch_size,
            seal_batch_window_ms=args.seal_batch_window_ms,
            seal_durability=args.seal_durability,
            seal_flush_interval_ms=args.seal_flush_interval_ms,
            ledger_tmpfs=args.ledger_tmpfs,
        )
        reports[mode] = mode_summary
        if args.strict_invariants:
            strict_violations.extend(_evaluate_strict_violations(mode, mode_summary))

    print(json.dumps(reports, indent=2, ensure_ascii=False))

    summary_lines = _format_summary_lines(reports)
    if args.summary_line:
        for line in summary_lines:
            sys.stderr.write(f"SUMMARY {line}\n")
    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    if strict_violations:
        sys.stderr.write("STRICT INVARIANT VIOLATIONS:\n")
        for violation in strict_violations:
            sys.stderr.write(f"  - {violation}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
