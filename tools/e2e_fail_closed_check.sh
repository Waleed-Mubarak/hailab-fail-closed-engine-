#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
export PYTHONPATH="$REPO_ROOT"

WORK_DIR="$(mktemp -d /tmp/hailab_e2e.XXXXXX)"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

POLICY_SRC="$REPO_ROOT/tools/policy.json"
POLICY_COPY="$WORK_DIR/policy.json"
POLICY_TAMPERED="$WORK_DIR/policy_tampered.json"
SIG_OUT="$WORK_DIR/policy.sig.json"

PRIV_KEY="$WORK_DIR/policy_ed25519_priv.pem"
PUB_KEY="$WORK_DIR/policy_ed25519_pub.pem"
WRONG_PRIV_KEY="$WORK_DIR/wrong_ed25519_priv.pem"
WRONG_PUB_KEY="$WORK_DIR/wrong_ed25519_pub.pem"

BUNDLE_PRIV="$WORK_DIR/bundle_ed25519_priv.pem"
BUNDLE_PUB="$WORK_DIR/bundle_ed25519_pub.pem"
BUNDLE_WRONG_PUB="$WORK_DIR/bundle_wrong_ed25519_pub.pem"

GATE_OK_LEDGER="$WORK_DIR/gate_ok_ledger.jsonl"
GATE_OK_PASSPORT="$WORK_DIR/gate_ok_passport.json"
GATE_BAD_LEDGER="$WORK_DIR/gate_bad_ledger.jsonl"
GATE_BAD_PASSPORT="$WORK_DIR/gate_bad_passport.json"

LEDGER_OK="$WORK_DIR/agent_ledger.jsonl"
PASSPORT_OK="$WORK_DIR/agent_passport.json"
LEDGER_CORRUPTED="$WORK_DIR/corrupted_ledger.jsonl"
PASSPORT_CORRUPTED="$WORK_DIR/corrupted_passport.json"
BUNDLE_TAR="$WORK_DIR/signed_bundle.tar.gz"
BUNDLE_TAMPERED="$WORK_DIR/tampered_bundle.tar.gz"
BUNDLE_EXTRACT="$WORK_DIR/bundle_extract"
BUNDLE_ISR_EXTRACT="$WORK_DIR/bundle_isr_extract"
WITNESS_HEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

echo "[1/7] Generating Ed25519 keys..."
openssl genpkey -algorithm Ed25519 -out "$PRIV_KEY" 2>/dev/null
openssl pkey -in "$PRIV_KEY" -pubout -out "$PUB_KEY" 2>/dev/null
openssl genpkey -algorithm Ed25519 -out "$WRONG_PRIV_KEY" 2>/dev/null
openssl pkey -in "$WRONG_PRIV_KEY" -pubout -out "$WRONG_PUB_KEY" 2>/dev/null

openssl genpkey -algorithm Ed25519 -out "$BUNDLE_PRIV" 2>/dev/null
openssl pkey -in "$BUNDLE_PRIV" -pubout -out "$BUNDLE_PUB" 2>/dev/null
openssl genpkey -algorithm Ed25519 -out "$WORK_DIR/bundle_wrong_priv.pem" 2>/dev/null
openssl pkey -in "$WORK_DIR/bundle_wrong_priv.pem" -pubout -out "$BUNDLE_WRONG_PUB" 2>/dev/null

cp "$POLICY_SRC" "$POLICY_COPY"

echo "[2/7] Signing policy and testing tamper/wrong-key rejection..."
PYTHONPATH="$REPO_ROOT" python3 tools/policy_signer.py sign \
  --policy "$POLICY_COPY" \
  --private-key "$PRIV_KEY" \
  --sig-out "$SIG_OUT" >/dev/null

PYTHONPATH="$REPO_ROOT" python3 tools/policy_signer.py verify \
  --policy "$POLICY_COPY" \
  --sig "$SIG_OUT" \
  --public-key "$PUB_KEY" >/dev/null

set +e
PYTHONPATH="$REPO_ROOT" python3 tools/policy_signer.py verify \
  --policy "$POLICY_COPY" \
  --sig "$SIG_OUT" \
  --public-key "$WRONG_PUB_KEY" >/dev/null 2>&1
RC_WRONG_POLICY_KEY=$?
set -e
test "$RC_WRONG_POLICY_KEY" -eq 2

python3 - "$POLICY_COPY" "$POLICY_TAMPERED" <<'PY'
import json, sys
data = json.loads(open(sys.argv[1], encoding="utf-8").read())
data["execution_limits"]["max_calls_per_session"] = 999
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps(data, indent=2) + "\n")
PY

set +e
PYTHONPATH="$REPO_ROOT" python3 tools/policy_signer.py verify \
  --policy "$POLICY_TAMPERED" \
  --sig "$SIG_OUT" \
  --public-key "$PUB_KEY" >/dev/null 2>&1
RC_TAMPERED_POLICY=$?
set -e
test "$RC_TAMPERED_POLICY" -eq 2

echo "[3/7] Testing fail-closed gate startup & wrong policy key..."
PING_OUT="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"ping"}' | PYTHONPATH="$REPO_ROOT" python3 tools/mcp_fail_closed_gate.py \
  --repo-root "$REPO_ROOT" \
  --policy "$POLICY_COPY" \
  --policy-sig "$SIG_OUT" \
  --policy-public-key "$PUB_KEY" \
  --require-policy-signature \
  --ledger "$GATE_OK_LEDGER" \
  --passport-out "$GATE_OK_PASSPORT" \
  --witness-key-hex "$WITNESS_HEX")"
echo "$PING_OUT" | grep -q '"policy_verified": true'

BAD_KEY_PING_OUT="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"ping"}' | PYTHONPATH="$REPO_ROOT" python3 tools/mcp_fail_closed_gate.py \
  --repo-root "$REPO_ROOT" \
  --policy "$POLICY_COPY" \
  --policy-sig "$SIG_OUT" \
  --policy-public-key "$WRONG_PUB_KEY" \
  --require-policy-signature \
  --ledger "$GATE_BAD_LEDGER" \
  --passport-out "$GATE_BAD_PASSPORT" \
  --witness-key-hex "$WITNESS_HEX")"
echo "$BAD_KEY_PING_OUT" | grep -q '"policy_verified": false'

echo "[3.5/7] Running AST bypass check and unit tests..."
PYTHONPATH="$REPO_ROOT" python3 tools/check_no_direct_handler_call.py >/dev/null
PYTHONPATH="$REPO_ROOT" python3 -m unittest tools.test_guarded_refusal_executor -v >/dev/null
PYTHONPATH="$REPO_ROOT" python3 -m unittest tools.test_grc_kri_report -v >/dev/null

echo "[4/7] Running live guarded agent on healthy ledger..."
AGENT_OK_OUT="$(PYTHONPATH="$REPO_ROOT" python3 tools/live_guarded_agent.py \
  --repo-root "$REPO_ROOT" \
  --mock-llm \
  --ledger "$LEDGER_OK" \
  --passport-out "$PASSPORT_OK")"
echo "$AGENT_OK_OUT" | grep -q '"passport_verified": true'

echo "[5/7] Testing corrupted ledger fail-closed lock..."
cp "$LEDGER_OK" "$LEDGER_CORRUPTED"
python3 - "$LEDGER_CORRUPTED" <<'PY'
import json, sys
p = sys.argv[1]
lines = open(p, encoding="utf-8").read().splitlines()
rec = json.loads(lines[0])
rec["reasons"] = ["TAMPERED_REASON"]
lines[0] = json.dumps(rec, ensure_ascii=False)
open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY

AGENT_CORRUPT_OUT="$(PYTHONPATH="$REPO_ROOT" python3 tools/live_guarded_agent.py \
  --repo-root "$REPO_ROOT" \
  --mock-llm \
  --ledger "$LEDGER_CORRUPTED" \
  --passport-out "$PASSPORT_CORRUPTED")"
echo "$AGENT_CORRUPT_OUT" | grep -q 'CORRUPTED_LEDGER_LOCKED'

echo "[6/7] Exporting signed audit bundle and verifying internal + external checks..."
PYTHONPATH="$REPO_ROOT" python3 tools/export_audit_bundle.py \
  --passport "$PASSPORT_OK" \
  --ledger "$LEDGER_OK" \
  --repo-root "$REPO_ROOT" \
  --witness-key-hex "$WITNESS_HEX" \
  --signing-key-pem "$BUNDLE_PRIV" \
  --out "$BUNDLE_TAR" >/dev/null

REPORT_JSON="$(tar -xOzf "$BUNDLE_TAR" verification_report.json)"
echo "$REPORT_JSON" | grep -q '"verifier_exit_code": 0'

BUNDLE_VERIFY_OK="$(PYTHONPATH="$REPO_ROOT" python3 tools/verify_audit_bundle.py \
  "$BUNDLE_TAR" \
  --public-key-pem "$BUNDLE_PUB")"
echo "$BUNDLE_VERIFY_OK" | grep -q '"valid": true'
echo "$BUNDLE_VERIFY_OK" | grep -q '"verifier_valid": true'
echo "$BUNDLE_VERIFY_OK" | grep -q '"signature_verified": true'

set +e
PYTHONPATH="$REPO_ROOT" python3 tools/verify_audit_bundle.py \
  "$BUNDLE_TAR" \
  --public-key-pem "$BUNDLE_WRONG_PUB" >/dev/null 2>&1
RC_BUNDLE_WRONG_KEY=$?
set -e
test "$RC_BUNDLE_WRONG_KEY" -eq 2

echo "[6.5/7] Negative post-signature tamper test & cross-ledger ISR check..."
mkdir -p "$BUNDLE_EXTRACT"
tar -xzf "$BUNDLE_TAR" -C "$BUNDLE_EXTRACT"

TARGET_JSONL="$(find "$BUNDLE_EXTRACT" -name '*.jsonl' | head -n 1 || true)"
test -n "$TARGET_JSONL"
python3 - "$TARGET_JSONL" <<'PY'
import sys
p = sys.argv[1]
raw = open(p, "rb").read()
assert raw, "Empty JSONL inside bundle"
idx = len(raw) - 2 if len(raw) > 2 else 0
mutated = bytearray(raw)
mutated[idx] = ord('0') if mutated[idx] != ord('0') else ord('f')
open(p, "wb").write(bytes(mutated))
PY
tar -czf "$BUNDLE_TAMPERED" -C "$BUNDLE_EXTRACT" .

set +e
PYTHONPATH="$REPO_ROOT" python3 tools/verify_audit_bundle.py \
  "$BUNDLE_TAMPERED" \
  --public-key-pem "$BUNDLE_PUB" >/dev/null 2>&1
RC_BUNDLE_TAMPERED=$?
set -e
test "$RC_BUNDLE_TAMPERED" -ne 0

mkdir -p "$BUNDLE_ISR_EXTRACT"
tar -xzf "$BUNDLE_TAR" -C "$BUNDLE_ISR_EXTRACT"

ISR_STATUS="SKIPPED"
SEALS_CANDIDATE="$(find "$BUNDLE_ISR_EXTRACT" -type f \( -name '*seal*.jsonl' -o -name 'refusal_ledger.jsonl' \) | head -n 1 || true)"
if [ -f "$REPO_ROOT/tools/impossible_state_reader.py" ] && [ -n "$SEALS_CANDIDATE" ]; then
  ISR_JSON="$(
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tools/impossible_state_reader.py" \
      "$SEALS_CANDIDATE" \
      --json \
      --fail-on-contradiction
  )"
  ISR_STATUS="$(
    printf '%s' "$ISR_JSON" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("verdict") or "CONSISTENT")'
  )"
fi
test "$ISR_STATUS" = "CONSISTENT"

echo "[7/7] Checking GRC KRI report on healthy and corrupted ledgers..."
KRI_OK_OUT="$(PYTHONPATH="$REPO_ROOT" python3 tools/grc_kri_report.py --ledger "$LEDGER_OK" --format json)"
echo "$KRI_OK_OUT" | python3 -c '
import json, sys
data = json.load(sys.stdin)
ind = data["indicators"]
counts = data["raw_counts"]

assert data["total_events"] >= 1, f"Expected events in healthy ledger: {data}"
assert counts["unauthorized_executions"] == 0, f"Unexpected unauthorized executions: {counts}"
assert ind["unauthorized_execution_rate_pct"] == 0.0, f"Unexpected unauthorized rate: {ind}"
assert counts["bypass_attempts"] == 0, f"Unexpected bypass attempts: {counts}"
assert ind["gateway_bypass_attempts"] == 0, f"Unexpected gateway bypass KRI: {ind}"
assert counts["integrity_failures"] == 0, f"Unexpected integrity failures in healthy ledger: {counts}"
'

KRI_CORRUPT_OUT="$(PYTHONPATH="$REPO_ROOT" python3 tools/grc_kri_report.py --ledger "$LEDGER_CORRUPTED" --format json)"
echo "$KRI_CORRUPT_OUT" | python3 -c '
import json, sys
data = json.load(sys.stdin)
counts = data["raw_counts"]

assert counts["bypass_attempts"] == 0, f"Unexpected bypass attempts in corrupted ledger: {counts}"
assert counts["integrity_failures"] >= 1, f"Expected integrity failure in corrupted ledger: {counts}"
'

python3 - "$KRI_OK_OUT" "$KRI_CORRUPT_OUT" <<'PY'
import json, sys
ok_data = json.loads(sys.argv[1])
bad_data = json.loads(sys.argv[2])
print(
    f"E2E SUMMARY | Healthy events={ok_data['total_events']}, "
    f"integrity_failures={ok_data['raw_counts']['integrity_failures']} | "
    f"Corrupted integrity_failures={bad_data['raw_counts']['integrity_failures']}, "
    f"bypass_attempts={bad_data['raw_counts']['bypass_attempts']}"
)
PY

PUB_FP="$(sha256sum "$BUNDLE_PUB" | awk '{print $1}' | cut -c1-16)"
VERDICT_HASH="$(
  {
    sha256sum "$LEDGER_OK" "$PASSPORT_OK" "$BUNDLE_TAR"
    echo "pub_fp=$PUB_FP isr=$ISR_STATUS wrong_policy=$RC_WRONG_POLICY_KEY tampered_policy=$RC_TAMPERED_POLICY wrong_bundle_key=$RC_BUNDLE_WRONG_KEY tampered_bundle=$RC_BUNDLE_TAMPERED"
  } | sha256sum | awk '{print $1}'
)"
echo "ALL E2E FAIL-CLOSED CHECKS PASSED. ISR=$ISR_STATUS PUB_FP=$PUB_FP VERDICT_HASH=$VERDICT_HASH"
