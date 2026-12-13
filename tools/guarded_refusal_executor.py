import base64
import copy
import hashlib
import hmac
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

GENESIS_REFUSAL_PROOF = "GENESIS_REFUSAL_PROOF"


def _normalize_for_json(obj: Any) -> Any:
    """يحوّل الأنواع غير المدعومة مباشرة في JSON إلى تمثيل حتمي."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, (bytes, bytearray)):
        return {
            "__type__": "bytes_b64",
            "value": base64.b64encode(bytes(obj)).decode("ascii"),
        }
    if isinstance(obj, dict):
        return {str(k): _normalize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_for_json(item) for item in obj]
    if isinstance(obj, set):
        normalized_items = [_normalize_for_json(item) for item in obj]
        return {
            "__type__": "set",
            "items": sorted(
                normalized_items,
                key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            ),
        }
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return _normalize_for_json(obj.to_dict())
    return {"__type__": type(obj).__name__, "repr": repr(obj)}


def _canonical_json(payload: Any) -> bytes:
    normalized = _normalize_for_json(payload)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def digest_obj(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj)).hexdigest()


def zeroize_mutable_context(obj: Any) -> None:
    """
    يصفّر الهياكل القابلة للتعديل في مكانها بعد أخذ التجزئة الجنائية عند الرفض.
    ملاحظة: لا يضمن مسح الكائنات غير القابلة للتعديل (مثل str أو bytes) في ذاكرة بايثون.
    """
    if isinstance(obj, bytearray):
        for i in range(len(obj)):
            obj[i] = 0
    elif isinstance(obj, dict):
        for k in list(obj.keys()):
            zeroize_mutable_context(obj[k])
            obj[k] = None
    elif isinstance(obj, list):
        for i in range(len(obj)):
            zeroize_mutable_context(obj[i])
            obj[i] = None


@dataclass
class RefusalProofRecord:
    seq: int
    timestamp_utc: str
    monotonic_ns: int
    gate_id: str
    session_id: str
    commitment_id: Optional[str]
    failure_class: str
    reason_code: str
    observed_context_digest: str
    expected_digest: Optional[str]
    prev_proof_hash: str
    proof_mac: str


class RefusalProofChain:
    """يبني سلسلة أدلة رفض وإغلاق حتمي (Fail-Closed) آمنة للتزامن وقابلة للتحقق المستقل."""

    def __init__(self, witness_key: bytes, gate_id: str = "fail-closed-mcp-gate"):
        if not isinstance(witness_key, (bytes, bytearray)) or len(witness_key) < 16:
            raise ValueError("WITNESS_KEY_TOO_WEAK_OR_MISSING")
        if not gate_id or not isinstance(gate_id, str):
            raise ValueError("INVALID_GATE_ID")
        self.witness_key = bytes(witness_key)
        self.gate_id = gate_id
        self.records: List[RefusalProofRecord] = []
        self._lock = threading.Lock()

    @staticmethod
    def compute_mac_with_key(witness_key: bytes, body: Dict[str, Any]) -> str:
        return hmac.new(witness_key, _canonical_json(body), hashlib.sha256).hexdigest()

    @staticmethod
    def _record_to_body(rec: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "seq": rec.get("seq"),
            "timestamp_utc": rec.get("timestamp_utc"),
            "monotonic_ns": rec.get("monotonic_ns"),
            "gate_id": rec.get("gate_id"),
            "session_id": rec.get("session_id"),
            "commitment_id": rec.get("commitment_id"),
            "failure_class": rec.get("failure_class"),
            "reason_code": rec.get("reason_code"),
            "observed_context_digest": rec.get("observed_context_digest"),
            "expected_digest": rec.get("expected_digest"),
            "prev_proof_hash": rec.get("prev_proof_hash"),
        }

    def append_refusal(
        self,
        *,
        session_id: str,
        failure_class: str,
        reason_code: str,
        observed_context: Any,
        commitment_id: Optional[str] = None,
        expected_obj: Any = None,
        zeroize_after_digest: bool = True,
    ) -> RefusalProofRecord:
        if not session_id or not failure_class or not reason_code:
            raise ValueError("MISSING_REQUIRED_REFUSAL_FIELDS")

        obs_digest = digest_obj(observed_context)
        exp_digest = digest_obj(expected_obj) if expected_obj is not None else None

        if zeroize_after_digest:
            zeroize_mutable_context(observed_context)
            if expected_obj is not None:
                zeroize_mutable_context(expected_obj)

        with self._lock:
            seq = len(self.records) + 1
            prev_hash = self.records[-1].proof_mac if self.records else GENESIS_REFUSAL_PROOF
            ts = datetime.now(timezone.utc).isoformat()
            mono_ns = time.monotonic_ns()

            body = {
                "seq": seq,
                "timestamp_utc": ts,
                "monotonic_ns": mono_ns,
                "gate_id": self.gate_id,
                "session_id": session_id,
                "commitment_id": commitment_id,
                "failure_class": failure_class,
                "reason_code": reason_code,
                "observed_context_digest": obs_digest,
                "expected_digest": exp_digest,
                "prev_proof_hash": prev_hash,
            }
            mac = self.compute_mac_with_key(self.witness_key, body)

            rec = RefusalProofRecord(
                seq=seq,
                timestamp_utc=ts,
                monotonic_ns=mono_ns,
                gate_id=self.gate_id,
                session_id=session_id,
                commitment_id=commitment_id,
                failure_class=failure_class,
                reason_code=reason_code,
                observed_context_digest=obs_digest,
                expected_digest=exp_digest,
                prev_proof_hash=prev_hash,
                proof_mac=mac,
            )
            self.records.append(rec)
            return rec

    @classmethod
    def verify_exported_payload(
        cls,
        payload: Dict[str, Any],
        witness_key: bytes,
        expected_gate_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """يتحقق من سلسلة الرفض المصدّرة بشكل مستقل دون كائن الذاكرة الأصلي."""
        errors: List[str] = []
        records = payload.get("records")
        gate_id = payload.get("gate_id")

        if not isinstance(gate_id, str) or not gate_id:
            errors.append("MISSING_OR_INVALID_GATE_ID")
        elif expected_gate_id and gate_id != expected_gate_id:
            errors.append("GATE_ID_MISMATCH")

        if not isinstance(records, list):
            return {
                "status": "INVALID",
                "entries": 0,
                "head_mac": None,
                "errors": errors + ["RECORDS_MUST_BE_LIST"],
            }

        expected_prev = GENESIS_REFUSAL_PROOF
        prev_mono: Optional[int] = None

        for idx, rec in enumerate(records):
            line_no = idx + 1
            if not isinstance(rec, dict):
                errors.append(f"RECORD_NOT_DICT_LINE_{line_no}")
                continue

            if rec.get("seq") != line_no:
                errors.append(f"REFUSAL_PROOF_SEQ_MISMATCH_LINE_{line_no}")
            if rec.get("gate_id") != gate_id:
                errors.append(f"REFUSAL_PROOF_GATE_MISMATCH_LINE_{line_no}")
            if rec.get("prev_proof_hash") != expected_prev:
                errors.append(f"REFUSAL_PROOF_PREV_HASH_MISMATCH_LINE_{line_no}")

            mono = rec.get("monotonic_ns")
            if not isinstance(mono, int):
                errors.append(f"REFUSAL_PROOF_MONO_INVALID_LINE_{line_no}")
            elif prev_mono is not None and mono < prev_mono:
                errors.append(f"REFUSAL_PROOF_MONO_REGRESSION_LINE_{line_no}")
            else:
                prev_mono = mono

            proof_mac = rec.get("proof_mac")
            if not isinstance(proof_mac, str):
                errors.append(f"REFUSAL_PROOF_MAC_MISSING_LINE_{line_no}")
            else:
                recomputed = cls.compute_mac_with_key(witness_key, cls._record_to_body(rec))
                if not hmac.compare_digest(proof_mac, recomputed):
                    errors.append(f"REFUSAL_PROOF_MAC_MISMATCH_LINE_{line_no}")
                expected_prev = proof_mac

        head_mac = records[-1].get("proof_mac") if records and isinstance(records[-1], dict) else None
        return {
            "status": "VALID" if not errors else "INVALID",
            "entries": len(records),
            "head_mac": head_mac,
            "errors": errors,
        }

    def export_json(self) -> str:
        with self._lock:
            snapshot = {
                "gate_id": self.gate_id,
                "records": [asdict(r) for r in self.records],
            }
        verification = self.verify_exported_payload(snapshot, self.witness_key, expected_gate_id=self.gate_id)
        return json.dumps(
            {
                "gate_id": self.gate_id,
                "verification": verification,
                "records": snapshot["records"],
            },
            indent=2,
            ensure_ascii=False,
        )


@dataclass(frozen=True)
class SingleUseCommitment:
    commitment_id: str
    session_id: str
    tool_name: str
    expected_session_call: int
    policy_digest: str
    args_digest: str
    commitment_mac: str


@dataclass
class ExecutionReceipt:
    allowed: bool
    commitment_id: str
    reason_code: str
    result: Any = None
    refusal_record: Optional[RefusalProofRecord] = None


class GuardedToolExecutor:
    """بوابة تنفيذ تربط استدعاء الأداة بالتزام ذري أحادي الاستهلاك وسلسلة إثبات رفض."""

    def __init__(
        self,
        *,
        witness_key: bytes,
        policy: Dict[str, Any],
        refusal_chain: RefusalProofChain,
    ):
        if not isinstance(witness_key, (bytes, bytearray)) or len(witness_key) < 16:
            raise ValueError("WITNESS_KEY_TOO_WEAK_OR_MISSING")
        if not isinstance(policy, dict):
            raise ValueError("INVALID_POLICY")
        self.witness_key = bytes(witness_key)
        self.policy = policy
        self.policy_digest = digest_obj(policy)
        self.refusal_chain = refusal_chain
        self._lock = threading.Lock()
        self._consumed_commitments: Set[str] = set()
        self._session_calls: Dict[str, int] = {}
        self._tools: Dict[str, Callable[[Dict[str, Any]], Any]] = {}

    def register_tool(self, name: str, fn: Callable[[Dict[str, Any]], Any]) -> None:
        self._tools[name] = fn

    def _sign_commitment(self, body: Dict[str, Any]) -> str:
        return hmac.new(self.witness_key, _canonical_json(body), hashlib.sha256).hexdigest()

    def issue_commitment(
        self,
        *,
        commitment_id: str,
        session_id: str,
        tool_name: str,
        expected_session_call: int,
        args: Dict[str, Any],
    ) -> SingleUseCommitment:
        body = {
            "commitment_id": commitment_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "expected_session_call": expected_session_call,
            "policy_digest": self.policy_digest,
            "args_digest": digest_obj(args),
        }
        return SingleUseCommitment(
            commitment_id=commitment_id,
            session_id=session_id,
            tool_name=tool_name,
            expected_session_call=expected_session_call,
            policy_digest=self.policy_digest,
            args_digest=body["args_digest"],
            commitment_mac=self._sign_commitment(body),
        )

    def _reject(
        self,
        *,
        session_id: str,
        commitment_id: Optional[str],
        failure_class: str,
        reason_code: str,
        observed_context: Dict[str, Any],
        expected_obj: Optional[Dict[str, Any]] = None,
    ) -> ExecutionReceipt:
        rec = self.refusal_chain.append_refusal(
            session_id=session_id,
            commitment_id=commitment_id,
            failure_class=failure_class,
            reason_code=reason_code,
            observed_context=observed_context,
            expected_obj=expected_obj,
            zeroize_after_digest=True,
        )
        return ExecutionReceipt(
            allowed=False,
            commitment_id=commitment_id or "",
            reason_code=reason_code,
            refusal_record=rec,
        )

    def execute(
        self,
        *,
        commitment: SingleUseCommitment,
        runtime_args: Dict[str, Any],
    ) -> ExecutionReceipt:
        observed = {
            "tool_name": commitment.tool_name,
            "expected_session_call": commitment.expected_session_call,
            "policy_digest": commitment.policy_digest,
            "args_digest": digest_obj(runtime_args),
            "args": copy.deepcopy(runtime_args),
        }

        expected_body = {
            "commitment_id": commitment.commitment_id,
            "session_id": commitment.session_id,
            "tool_name": commitment.tool_name,
            "expected_session_call": commitment.expected_session_call,
            "policy_digest": commitment.policy_digest,
            "args_digest": commitment.args_digest,
        }
        recomputed_mac = self._sign_commitment(expected_body)
        if not hmac.compare_digest(commitment.commitment_mac, recomputed_mac):
            return self._reject(
                session_id=commitment.session_id,
                commitment_id=commitment.commitment_id,
                failure_class="COMMITMENT_INTEGRITY",
                reason_code="INVALID_COMMITMENT_MAC",
                observed_context=observed,
            )

        if not hmac.compare_digest(commitment.policy_digest, self.policy_digest):
            return self._reject(
                session_id=commitment.session_id,
                commitment_id=commitment.commitment_id,
                failure_class="POLICY_DRIFT",
                reason_code="POLICY_DIGEST_MISMATCH",
                observed_context=observed,
                expected_obj={"policy_digest": self.policy_digest},
            )

        current_args_digest = digest_obj(runtime_args)
        if not hmac.compare_digest(current_args_digest, commitment.args_digest):
            return self._reject(
                session_id=commitment.session_id,
                commitment_id=commitment.commitment_id,
                failure_class="TOCTOU_DRIFT",
                reason_code="ARGS_DIGEST_MISMATCH",
                observed_context=observed,
                expected_obj={"args_digest": commitment.args_digest, "tool_name": commitment.tool_name},
            )

        allowed_tools = set(self.policy.get("allowed_tools", []))
        if commitment.tool_name not in allowed_tools or commitment.tool_name not in self._tools:
            return self._reject(
                session_id=commitment.session_id,
                commitment_id=commitment.commitment_id,
                failure_class="POLICY_DENIAL",
                reason_code="TOOL_NOT_ALLOWED_OR_UNREGISTERED",
                observed_context=observed,
                expected_obj={"allowed_tools": sorted(allowed_tools)},
            )

        denial: Optional[Tuple[str, str, Optional[Dict[str, Any]]]] = None
        with self._lock:
            if commitment.commitment_id in self._consumed_commitments:
                denial = ("REPLAY_OR_RACE", "COMMITMENT_ALREADY_CONSUMED", None)
            else:
                current_call_no = self._session_calls.get(commitment.session_id, 0) + 1
                if commitment.expected_session_call != current_call_no:
                    denial = (
                        "SESSION_SEQUENCE_DRIFT",
                        "UNEXPECTED_SESSION_CALL_COUNT",
                        {"expected_session_call": current_call_no},
                    )
                else:
                    self._consumed_commitments.add(commitment.commitment_id)
                    self._session_calls[commitment.session_id] = current_call_no

        if denial is not None:
            failure_class, reason_code, expected_obj = denial
            return self._reject(
                session_id=commitment.session_id,
                commitment_id=commitment.commitment_id,
                failure_class=failure_class,
                reason_code=reason_code,
                observed_context=observed,
                expected_obj=expected_obj,
            )

        tool_fn = self._tools[commitment.tool_name]
        output = tool_fn(runtime_args)
        return ExecutionReceipt(
            allowed=True,
            commitment_id=commitment.commitment_id,
            reason_code="EXECUTED_WITH_SINGLE_USE_COMMITMENT",
            result=output,
        )


def run_concurrency_race_demo(
    gate: GuardedToolExecutor,
    chain: RefusalProofChain,
    witness_key: bytes,
    workers: int = 8,
) -> None:
    """يختبر سباق التزامن على التزام واحد: فائز واحد فقط ورفض البقية مع توثيق السلسلة."""
    execution_counter = {"count": 0}
    counter_lock = threading.Lock()

    def counted_tool(args: Dict[str, Any]) -> Dict[str, Any]:
        with counter_lock:
            execution_counter["count"] += 1
            run_no = execution_counter["count"]
        return {"service": args["service"], "run_no": run_no, "status": "ok"}

    gate.register_tool("counted_check", counted_tool)

    race_commitment = gate.issue_commitment(
        commitment_id="c-race-001",
        session_id="sess-race",
        tool_name="counted_check",
        expected_session_call=1,
        args={"service": "hailab-race-target"},
    )

    def worker_attempt(_: int) -> ExecutionReceipt:
        return gate.execute(
            commitment=race_commitment,
            runtime_args={"service": "hailab-race-target"},
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(worker_attempt, i) for i in range(workers)]
        receipts = [f.result() for f in futures]

    winners = [r for r in receipts if r.allowed]
    refusals = [r for r in receipts if not r.allowed]
    exported = json.loads(chain.export_json())
    verification = RefusalProofChain.verify_exported_payload(exported, witness_key)

    print("=" * 64)
    print(f"Total workers : {workers}")
    print(f"Tool runs     : {execution_counter['count']}")
    print(f"Winners       : {len(winners)}")
    print(f"Refusals      : {len(refusals)}")
    print(f"Refusal codes : {sorted(set(r.reason_code for r in refusals))}")
    print(f"Chain status  : {verification['status']} (entries={verification['entries']}, errors={verification['errors']})")
    print(f"Chain head MAC: {verification['head_mac']}")
    print("=" * 64)


if __name__ == "__main__":
    key = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    chain = RefusalProofChain(witness_key=key)
    gate = GuardedToolExecutor(
        witness_key=key,
        policy={"allowed_tools": ["check_service_status", "counted_check"]},
        refusal_chain=chain,
    )
    gate.register_tool("check_service_status", lambda args: {"service": args["service"], "status": "healthy"})

    # 1) طلب سليم يُنفّذ مرة واحدة
    valid_args = {"service": "hailab-core"}
    c1 = gate.issue_commitment(
        commitment_id="c-001",
        session_id="sess-alpha",
        tool_name="check_service_status",
        expected_session_call=1,
        args=valid_args,
    )
    r1 = gate.execute(commitment=c1, runtime_args=valid_args)
    print("1. Valid call   :", r1.allowed, r1.reason_code, r1.result)

    # 2) إعادة بث نفس الالتزام (Replay)
    r2 = gate.execute(commitment=c1, runtime_args=valid_args)
    print("2. Replay call  :", r2.allowed, r2.reason_code)

    # 3) تعديل المعاملات بعد إصدار الالتزام (TOCTOU) + تسجيل تجزئة السياق المرصود المصفّر
    c2 = gate.issue_commitment(
        commitment_id="c-002",
        session_id="sess-alpha",
        tool_name="check_service_status",
        expected_session_call=2,
        args={"service": "hailab-core"},
    )
    drifted_args = {"service": "prod-db", "force": True}
    r3 = gate.execute(commitment=c2, runtime_args=drifted_args)
    proof_digest = r3.refusal_record.observed_context_digest if r3.refusal_record else None
    print("3. TOCTOU call  :", r3.allowed, r3.reason_code, "| refusal_obs_digest:", proof_digest)

    # 4) اختبار سباق التزامن متعدد الخيوط
    run_concurrency_race_demo(gate, chain, key, workers=8)
