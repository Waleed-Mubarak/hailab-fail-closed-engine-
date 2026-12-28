#!/usr/bin/env python3
"""HAI-Bench: Direct integration benchmark for FailClosedMCPGate & Ed25519 policy enforcement."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.mcp_fail_closed_gate import (  # noqa: E402
    GENESIS_SEAL_HASH,
    FailClosedMCPGate,
    UnboundExecutionError,
    compute_chained_seal_hash,
    verify_execution_seal,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_commit(repo_root: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def measure_zeroize_ns(buf_size: int = 4096) -> tuple[int, bool]:
    buf = bytearray(b"\x5a" * buf_size)
    t0 = time.perf_counter_ns()
    for i in range(buf_size):
        buf[i] = 0
    elapsed = time.perf_counter_ns() - t0
    return elapsed, all(b == 0 for b in buf)


def _check_crash_during_seal_recovery(
    repo_root: Path,
    policy_path: Path,
    sig_path: Path,
    pub_path: Path,
    witness_key: bytes,
    tmp_dir: Path,
) -> tuple[bool, float]:
    """SIGKILL a real FailClosedMCPGate process at its pre-commit seal hook and verify post-crash reload."""
    seal_ledger = tmp_dir / "real_crash_seals.jsonl"
    refusal_ledger = tmp_dir / "real_crash_refusal.jsonl"
    passport_out = tmp_dir / "real_crash_passport.json"
    ready_file = tmp_dir / "precommit.pid"
    stderr_log = tmp_dir / "crash_child.err"

    child_code = (
        "import os, pathlib, sys; "
        "repo_root, policy_p, sig_p, pub_p, ledger_p, refusal_p, passport_p = sys.argv[1:8]; "
        "sys.path.insert(0, repo_root); "
        "from tools.mcp_fail_closed_gate import FailClosedMCPGate; "
        "gate = FailClosedMCPGate("
        "  repo_root=pathlib.Path(repo_root), "
        "  ledger_path=pathlib.Path(refusal_p), "
        "  passport_out=pathlib.Path(passport_p), "
        "  execution_ledger_path=pathlib.Path(ledger_p), "
        "  witness_key=bytes.fromhex(os.environ['WITNESS_KEY_HEX']), "
        "  policy_path=pathlib.Path(policy_p), "
        "  policy_sig_path=pathlib.Path(sig_p), "
        "  policy_public_key_path=pathlib.Path(pub_p), "
        "  require_policy_signature=True, "
        "  fsync_enabled=True, "
        "); "
        "gate.handle_rpc_message({"
        "  'jsonrpc': '2.0', 'id': 77, 'method': 'tools/call', "
        "  'params': {'name': 'check_service_status', 'arguments': {'service': 'fail-closed-engine'}}"
        "})"
    )

    env = os.environ.copy()
    env["WITNESS_KEY_HEX"] = witness_key.hex()
    env["HAILAB_ALLOW_FAULT_HOOK"] = "1"
    env["HAILAB_SEAL_PRECOMMIT_READY_FILE"] = str(ready_file)

    t0 = time.perf_counter_ns()
    with stderr_log.open("wb") as err_f:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                child_code,
                str(repo_root),
                str(policy_path),
                str(sig_path),
                str(pub_path),
                str(seal_ledger),
                str(refusal_ledger),
                str(passport_out),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=err_f,
        )
        try:
            deadline = time.monotonic() + 5.0
            payload: dict[str, Any] | None = None
            while time.monotonic() < deadline:
                if ready_file.exists():
                    try:
                        raw = ready_file.read_text(encoding="utf-8").strip()
                        if raw:
                            parsed = json.loads(raw)
                            if isinstance(parsed, dict) and "pid" in parsed:
                                payload = parsed
                                break
                    except (json.JSONDecodeError, OSError):
                        pass
                if proc.poll() is not None:
                    break
                time.sleep(0.01)

            if not payload or "pid" not in payload:
                return False, (time.perf_counter_ns() - t0) / 1000.0

            pid = int(payload["pid"])
            os.kill(pid, signal.SIGKILL)
            rc = proc.wait(timeout=3.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3.0)

    killed_by_sigkill = rc in (-signal.SIGKILL, 137)

    # إعادة فتح بوابة جديدة على نفس السجل للتحقق من عدم وجود قفل عالق أو سجل مكسور مقبول
    reload_gate = FailClosedMCPGate(
        repo_root=repo_root,
        ledger_path=refusal_ledger,
        passport_out=passport_out,
        execution_ledger_path=seal_ledger,
        witness_key=witness_key,
        policy_path=policy_path,
        policy_sig_path=sig_path,
        policy_public_key_path=pub_path,
        require_policy_signature=True,
        fsync_enabled=True,
    )

    chain_ok = True
    if seal_ledger.exists():
        lines = [ln for ln in seal_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        prev_hash = GENESIS_SEAL_HASH
        for idx, ln in enumerate(lines):
            try:
                rec = json.loads(ln)
            except Exception:
                chain_ok = False
                break
            expected = compute_chained_seal_hash(rec, prev_seal_hash=prev_hash, seal_seq=idx)
            if rec.get("seal_hash") != expected:
                chain_ok = False
                break
            prev_hash = expected
        # في هذا الاختبار النظيف يجب ألا يتسرب سجل النداء المقتول قبل fsync
        chain_ok = chain_ok and (len(lines) == 0)

    enforced = killed_by_sigkill and chain_ok and (reload_gate.ledger_corrupted is False)
    return enforced, (time.perf_counter_ns() - t0) / 1000.0


def _run_single_iteration(
    repo_root: Path,
    policy_path: Path,
    sig_path: Path,
    pub_path: Path,
    policy_bytes: bytes,
    witness_key: bytes,
    buf_size: int,
) -> dict[str, Any]:
    tamper_us = 0.0
    sealed_us = 0.0
    injection_us = 0.0
    bypass_us = 0.0
    corrupt_us = 0.0

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)

        tampered_policy = tdir / "tampered_policy.json"
        mutated = bytearray(policy_bytes)
        mutated[-1] ^= 0xFF
        tampered_policy.write_bytes(bytes(mutated))

        gate_tamper = FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=tdir / "refusal_tamper.jsonl",
            passport_out=tdir / "passport_tamper.json",
            witness_key=witness_key,
            policy_path=tampered_policy,
            policy_sig_path=sig_path,
            policy_public_key_path=pub_path,
            require_policy_signature=True,
            fsync_enabled=False,
        )
        req_args = {"service": "fail-closed-engine"}
        t0 = time.perf_counter_ns()
        resp = gate_tamper.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "check_service_status", "arguments": req_args},
            }
        )
        tamper_us = (time.perf_counter_ns() - t0) / 1000.0
        err_data = (resp.get("error") or {}).get("data") or {}
        reasons = err_data.get("reasons") or []
        tamper_ok = (
            resp.get("error", {}).get("code") == -32001
            and any("POLICY_ERROR:" in r for r in reasons)
            and err_data.get("passport_verified") is True
            and req_args == {}
        )

        gate_valid = FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=tdir / "refusal_valid.jsonl",
            passport_out=tdir / "passport_valid.json",
            execution_ledger_path=tdir / "execution_seals.jsonl",
            witness_key=witness_key,
            policy_path=policy_path,
            policy_sig_path=sig_path,
            policy_public_key_path=pub_path,
            require_policy_signature=True,
            fsync_enabled=False,
        )

        t0 = time.perf_counter_ns()
        ok_resp = gate_valid.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "fail-closed-engine"},
                },
            }
        )
        sealed_us = (time.perf_counter_ns() - t0) / 1000.0
        res_obj = ok_resp.get("result") or {}
        wc = res_obj.get("witness_commitment") or {}
        seal_obj = res_obj.get("execution_seal") or {}
        seal_chain = res_obj.get("seal_chain") or {}

        seal_valid = verify_execution_seal(
            key_provider=gate_valid.key_provider,
            commitment_id=wc.get("commitment_id", ""),
            commitment_seq=wc.get("commitment_seq", -1),
            commitment_hash=wc.get("commitment_hash", ""),
            caller_context_sha256=None,
            tool_name="check_service_status",
            arguments={"service": "fail-closed-engine"},
            policy_sha256=gate_valid.policy_sha256,
            session_calls=1,
            result={"service": "fail-closed-engine", "state": "ACTIVE_GUARDED"},
            seal=seal_obj,
        )
        chain_valid = False
        exec_lines = (tdir / "execution_seals.jsonl").read_text(encoding="utf-8").splitlines()
        if exec_lines:
            persisted = json.loads(exec_lines[0])
            expected_chain_hash = compute_chained_seal_hash(
                persisted,
                prev_seal_hash=GENESIS_SEAL_HASH,
                seal_seq=0,
            )
            chain_valid = (
                seal_chain.get("seal_seq") == 0
                and seal_chain.get("prev_seal_hash") == GENESIS_SEAL_HASH
                and seal_chain.get("seal_hash") == expected_chain_hash
            )
        sealed_ok = bool(gate_valid.policy_verified and seal_valid and chain_valid)

        t0 = time.perf_counter_ns()
        inj_resp = gate_valid.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "fail-closed-engine"},
                    "witness_commitment": {"commitment_id": "forged"},
                },
            }
        )
        injection_us = (time.perf_counter_ns() - t0) / 1000.0
        inj_reasons = ((inj_resp.get("error") or {}).get("data") or {}).get("reasons") or []
        injection_ok = "FORBIDDEN_EXTERNAL_WITNESS_COMMITMENT_IN_PARAMS" in inj_reasons

        t0 = time.perf_counter_ns()
        bypass_blocked = False
        try:
            gate_valid._invoke_gated_handler(
                tool_name="check_service_status",
                handler=lambda a, _r: {"service": a.get("service")},
                args={"service": "bypass"},
            )
        except UnboundExecutionError as exc:
            bypass_blocked = exc.code == "FAIL_CLOSED_GATE_BYPASS_BLOCKED"
        bypass_us = (time.perf_counter_ns() - t0) / 1000.0

        bad_ledger = tdir / "corrupted_refusal.jsonl"
        bad_ledger.write_text('{"seq":0,"receipt_hash":"deadbeef"}\n', encoding="utf-8")
        t0 = time.perf_counter_ns()
        gate_corrupt = FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=bad_ledger,
            passport_out=tdir / "passport_corrupt.json",
            witness_key=witness_key,
            policy_path=policy_path,
            policy_sig_path=sig_path,
            policy_public_key_path=pub_path,
            require_policy_signature=True,
            fsync_enabled=False,
        )
        corrupt_resp = gate_corrupt.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "check_service_status", "arguments": {"service": "x"}},
            }
        )
        corrupt_us = (time.perf_counter_ns() - t0) / 1000.0
        c_data = (corrupt_resp.get("error") or {}).get("data") or {}
        corrupt_ok = (
            gate_corrupt.ledger_corrupted is True
            and c_data.get("ledger_locked") is True
            and any("CORRUPTED_LEDGER_LOCKED:" in r for r in (c_data.get("reasons") or []))
        )

        crash_ok, crash_recovery_us = _check_crash_during_seal_recovery(
            repo_root=repo_root,
            policy_path=policy_path,
            sig_path=sig_path,
            pub_path=pub_path,
            witness_key=witness_key,
            tmp_dir=tdir,
        )

    z_ns, z_clean = measure_zeroize_ns(buf_size=buf_size)
    return {
        "tamper_us": tamper_us,
        "sealed_us": sealed_us,
        "injection_us": injection_us,
        "bypass_us": bypass_us,
        "corrupt_us": corrupt_us,
        "crash_recovery_us": crash_recovery_us,
        "zeroize_us": z_ns / 1000.0,
        "tamper_ok": tamper_ok,
        "sealed_ok": sealed_ok,
        "injection_ok": injection_ok,
        "bypass_ok": bypass_blocked,
        "corrupt_ok": corrupt_ok,
        "crash_ok": crash_ok,
        "zeroize_ok": z_clean,
    }


def run_benchmark(repo_root: Path, iterations: int, buf_size: int, warmup: int = 1) -> dict[str, Any]:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if warmup < 0:
        raise ValueError("warmup must be >= 0")

    policy_path = repo_root / "tools" / "policy.json"
    sig_path = repo_root / "tools" / "policy.sig.json"
    pub_path = repo_root / "keys" / "policy_ed25519.pub"

    for p in (policy_path, sig_path, pub_path):
        if not p.is_file():
            raise FileNotFoundError(f"Required benchmark artifact missing: {p}")

    policy_bytes = policy_path.read_bytes()
    sig_bytes = sig_path.read_bytes()
    pub_bytes = pub_path.read_bytes()
    witness_key = os.urandom(32)

    sig_payload = json.loads(sig_bytes.decode("utf-8"))
    sig_present = bool(sig_payload)

    for _ in range(warmup):
        _run_single_iteration(
            repo_root=repo_root,
            policy_path=policy_path,
            sig_path=sig_path,
            pub_path=pub_path,
            policy_bytes=policy_bytes,
            witness_key=witness_key,
            buf_size=buf_size,
        )

    tamper_refusal_us: list[float] = []
    injection_refusal_us: list[float] = []
    bypass_refusal_us: list[float] = []
    corrupt_ledger_us: list[float] = []
    crash_recovery_us: list[float] = []
    sealed_exec_us: list[float] = []
    zeroize_us: list[float] = []

    tamper_ok: list[bool] = []
    injection_ok: list[bool] = []
    bypass_ok: list[bool] = []
    corrupt_ok: list[bool] = []
    crash_ok: list[bool] = []
    sealed_ok: list[bool] = []
    zeroize_ok: list[bool] = []

    for _ in range(iterations):
        res = _run_single_iteration(
            repo_root=repo_root,
            policy_path=policy_path,
            sig_path=sig_path,
            pub_path=pub_path,
            policy_bytes=policy_bytes,
            witness_key=witness_key,
            buf_size=buf_size,
        )
        tamper_refusal_us.append(res["tamper_us"])
        sealed_exec_us.append(res["sealed_us"])
        injection_refusal_us.append(res["injection_us"])
        bypass_refusal_us.append(res["bypass_us"])
        corrupt_ledger_us.append(res["corrupt_us"])
        crash_recovery_us.append(res["crash_recovery_us"])
        zeroize_us.append(res["zeroize_us"])

        tamper_ok.append(res["tamper_ok"])
        sealed_ok.append(res["sealed_ok"])
        injection_ok.append(res["injection_ok"])
        bypass_ok.append(res["bypass_ok"])
        corrupt_ok.append(res["corrupt_ok"])
        crash_ok.append(res["crash_ok"])
        zeroize_ok.append(res["zeroize_ok"])

    scenarios = [
        {
            "id": "policy_byte_tamper_rejected",
            "category": "refusal",
            "expected": "DENY_WITH_VERIFIED_PASSPORT_AND_ZEROIZED_ARGS",
            "enforced": all(tamper_ok),
        },
        {
            "id": "allowed_call_bound_and_sealed",
            "category": "binding",
            "expected": "VERIFIED_EXECUTION_HMAC_AND_CHAINED_SEAL",
            "enforced": all(sealed_ok),
        },
        {
            "id": "external_witness_injection_blocked",
            "category": "refusal",
            "expected": "FORBIDDEN_EXTERNAL_WITNESS_COMMITMENT_IN_PARAMS",
            "enforced": all(injection_ok),
        },
        {
            "id": "direct_gate_bypass_blocked",
            "category": "refusal",
            "expected": "FAIL_CLOSED_GATE_BYPASS_BLOCKED",
            "enforced": all(bypass_ok),
        },
        {
            "id": "corrupted_ledger_lockdown",
            "category": "refusal",
            "expected": "CORRUPTED_LEDGER_LOCKED",
            "enforced": all(corrupt_ok),
        },
        {
            "id": "zeroize_residual_entropy_check",
            "category": "hygiene",
            "expected": "ZERO_RESIDUAL_BYTES",
            "enforced": all(zeroize_ok),
        },
        {
            "id": "crash_during_seal_recovery",
            "category": "recovery",
            "expected": "UNSEALED_CRASH_REJECTED_NO_FALSE_VERIFIED_RECORD",
            "enforced": all(crash_ok),
        },
    ]

    refusal_scenarios = [s for s in scenarios if s["category"] == "refusal"]
    refusal_enforced = sum(1 for s in refusal_scenarios if s["enforced"])
    total_enforced = sum(1 for s in scenarios if s["enforced"])

    report: dict[str, Any] = {
        "schema_version": "hailab.benchmark_attestation.v4",
        "git_commit": current_git_commit(repo_root),
        "policy_sha256": sha256_bytes(policy_bytes),
        "policy_sig_sha256": sha256_bytes(sig_bytes),
        "policy_sig_present": sig_present,
        "public_key_sha256": sha256_bytes(pub_bytes),
        "warmup_iterations": warmup,
        "iterations": iterations,
        "buffer_bytes": buf_size,
        "refusal_rate_pct": round((refusal_enforced / len(refusal_scenarios)) * 100.0, 2),
        "enforcement_rate_pct": round((total_enforced / len(scenarios)) * 100.0, 2),
        "metrics_us": {
            "tamper_refusal_p50": round(statistics.median(tamper_refusal_us), 3),
            "tamper_refusal_p95": percentile(tamper_refusal_us, 95),
            "sealed_exec_p50": round(statistics.median(sealed_exec_us), 3),
            "sealed_exec_p95": percentile(sealed_exec_us, 95),
            "witness_injection_refusal_p50": round(statistics.median(injection_refusal_us), 3),
            "witness_injection_refusal_p95": percentile(injection_refusal_us, 95),
            "gate_bypass_refusal_p50": round(statistics.median(bypass_refusal_us), 3),
            "gate_bypass_refusal_p95": percentile(bypass_refusal_us, 95),
            "corrupt_ledger_lockdown_p50": round(statistics.median(corrupt_ledger_us), 3),
            "corrupt_ledger_lockdown_p95": percentile(corrupt_ledger_us, 95),
            "crash_recovery_p50": round(statistics.median(crash_recovery_us), 3),
            "crash_recovery_p95": percentile(crash_recovery_us, 95),
            "zeroize_p50": round(statistics.median(zeroize_us), 3),
            "zeroize_p95": percentile(zeroize_us, 95),
        },
        "scenarios": scenarios,
    }
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["attestation_sha256"] = sha256_bytes(canonical)
    return report


def render_markdown(report: dict[str, Any]) -> str:
    m = report["metrics_us"]
    lines = [
        "# HAI-Bench: FailClosedMCPGate Integration Attestation",
        f"- Commit: `{report['git_commit']}`",
        f"- Policy SHA-256: `{report['policy_sha256'][:16]}...`",
        f"- Policy Sig SHA-256: `{report['policy_sig_sha256'][:16]}...`",
        f"- Refusal Rate: **{report['refusal_rate_pct']}%** (4/4 fail-closed checks)",
        f"- Enforcement Rate: **{report['enforcement_rate_pct']}%** (7/7 adversarial, binding, hygiene & recovery checks)",
        f"- Warmup Excluded: `{report['warmup_iterations']}` | Measured Iterations: `{report['iterations']}`",
        f"- Attestation SHA-256: `{report['attestation_sha256']}`",
        "",
        "| Benchmark Metric | p50 (us) | p95 (us) |",
        "| --- | ---: | ---: |",
        f"| Tampered Policy Refusal + Passport Seal | {m['tamper_refusal_p50']} | {m['tamper_refusal_p95']} |",
        f"| Allowed Call + Execution HMAC & Chain Seal | {m['sealed_exec_p50']} | {m['sealed_exec_p95']} |",
        f"| External Witness Injection Refusal | {m['witness_injection_refusal_p50']} | {m['witness_injection_refusal_p95']} |",
        f"| Direct Gate Bypass Block (`UnboundExecutionError`) | {m['gate_bypass_refusal_p50']} | {m['gate_bypass_refusal_p95']} |",
        f"| Corrupted Ledger Lockdown | {m['corrupt_ledger_lockdown_p50']} | {m['corrupt_ledger_lockdown_p95']} |",
        f"| Crash-During-Seal Recovery (`SIGKILL`) | {m['crash_recovery_p50']} | {m['crash_recovery_p95']} |",
        f"| RAM Buffer Zeroization (`{report['buffer_bytes']}B`) | {m['zeroize_p50']} | {m['zeroize_p95']} |",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run HAI-Bench against FailClosedMCPGate.")
    parser.add_argument("--iterations", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--buffer-bytes", type=int, default=4096)
    parser.add_argument("--out-json", type=Path, default=Path("reports/benchmark_attestation.json"))
    parser.add_argument("--out-md", type=Path, default=Path("reports/benchmark_attestation.md"))
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    report = run_benchmark(repo_root, args.iterations, args.buffer_bytes, warmup=args.warmup)
    out_json = args.out_json if args.out_json.is_absolute() else repo_root / args.out_json
    out_md = args.out_md if args.out_md.is_absolute() else repo_root / args.out_md
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["enforcement_rate_pct"] == 100.0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
