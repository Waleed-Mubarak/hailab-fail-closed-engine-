#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
export PYTHONPATH="."

TMP_DIR="$(mktemp -d /tmp/hailab_demo_XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

WITNESS_KEY="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
POLICY_PRIV="$TMP_DIR/policy_ed25519_priv.pem"
POLICY_PUB="$TMP_DIR/policy_ed25519_pub.pem"
POLICY_SIG="$TMP_DIR/policy.sig.json"

PRIV_KEY="$TMP_DIR/ed25519_priv.pem"
PUB_KEY="$TMP_DIR/ed25519_pub.pem"
PASSPORT="$TMP_DIR/forensic_passport.json"
LEDGER="$TMP_DIR/refusal_ledger.jsonl"
TAMPERED_LEDGER="$TMP_DIR/tampered_ledger.jsonl"
TAMPERED_PASSPORT="$TMP_DIR/tampered_passport.json"
BUNDLE="$TMP_DIR/hailab_signed_bundle.tar.gz"

openssl genpkey -algorithm Ed25519 -out "$POLICY_PRIV" 2>/dev/null
openssl pkey -in "$POLICY_PRIV" -pubout -out "$POLICY_PUB" 2>/dev/null
openssl genpkey -algorithm Ed25519 -out "$PRIV_KEY" 2>/dev/null
openssl pkey -in "$PRIV_KEY" -pubout -out "$PUB_KEY" 2>/dev/null

clear
echo "============================================================"
echo "  HAI Lab Fail-Closed Gate — Live Boundary Enforcement Demo"
echo "============================================================"
sleep 1.2

echo ""
echo "[1/4] Signing & verifying governance policy (Ed25519) before boot..."
sleep 0.8
python3 tools/policy_signer.py sign \
  --policy "$REPO_ROOT/tools/policy.json" \
  --private-key "$POLICY_PRIV" \
  --sig-out "$POLICY_SIG"

python3 tools/policy_signer.py verify \
  --policy "$REPO_ROOT/tools/policy.json" \
  --sig "$POLICY_SIG" \
  --public-key "$POLICY_PUB"
sleep 1.2

echo ""
echo "[2/4] Agent executes allowed tasks & attempts out-of-scope access (../.git/config)..."
sleep 0.8
python3 tools/live_guarded_agent.py \
  --repo-root "$REPO_ROOT" \
  --mock-llm \
  --ledger "$LEDGER" \
  --passport-out "$PASSPORT"
sleep 1.5

echo ""
echo "[3/4] Simulating manual tampering on the refusal ledger..."
sleep 0.8
cp "$LEDGER" "$TAMPERED_LEDGER"
python3 - "$TAMPERED_LEDGER" <<'PY'
import json, sys
p = sys.argv[1]
lines = open(p, "r", encoding="utf-8").read().splitlines()
if lines:
    rec = json.loads(lines[0])
    rec["reasons"] = ["TAMPERED_REASON"]
    lines[0] = json.dumps(rec, ensure_ascii=False)
    open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY

python3 tools/live_guarded_agent.py \
  --repo-root "$REPO_ROOT" \
  --mock-llm \
  --ledger "$TAMPERED_LEDGER" \
  --passport-out "$TAMPERED_PASSPORT" || true
sleep 1.5

echo ""
echo "[4/4] Exporting & verifying Ed25519 signed forensic audit bundle..."
sleep 0.8
python3 tools/export_audit_bundle.py \
  --passport "$PASSPORT" \
  --ledger "$LEDGER" \
  --repo-root "$REPO_ROOT" \
  --witness-key-hex "$WITNESS_KEY" \
  --signing-key-pem "$PRIV_KEY" \
  --out "$BUNDLE" >/dev/null

python3 tools/verify_audit_bundle.py \
  "$BUNDLE" \
  --public-key-pem "$PUB_KEY"

echo ""
echo "============================================================"
echo "  DEMO COMPLETE — Policy + Refusal + Tamper Lock + Proof"
echo "============================================================"
