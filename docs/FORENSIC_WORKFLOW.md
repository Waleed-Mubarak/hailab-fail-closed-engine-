# End-to-End Forensic Verification Workflow

This guide demonstrates the complete lifecycle of a fail-closed refusal and independent cryptographic verification—from intercepting an unauthorized tool call to auditing the resulting refusal ledger and forensic passport.

---

## 1. Prerequisites & Witness Key Setup

Use a dedicated 32-byte (64-hex-character) witness key for local testing:

```bash
export WITNESS_KEY_HEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
mkdir -p /tmp/hailab_forensic_demo
```

---

## 2. Trigger a Fail-Closed Refusal & Generate Evidence

Send a disallowed JSON-RPC `tools/call` request (e.g., path traversal `../secret.txt`) through `mcp_fail_closed_gate.py`. The gate refuses execution before invoking any handler, appends a hash-chained receipt to the refusal ledger, and writes a signed forensic passport:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":"demo-1","method":"tools/call","params":{"name":"read_repo_file","arguments":{"path":"../secret.txt"}}}' \
  | python3 -m tools.mcp_fail_closed_gate \
      --repo-root . \
      --ledger /tmp/hailab_forensic_demo/refusal_ledger.jsonl \
      --passport-out /tmp/hailab_forensic_demo/gate_passport.json \
      --witness-key-hex "$WITNESS_KEY_HEX"
```

### Expected Artifacts Produced
* `/tmp/hailab_forensic_demo/refusal_ledger.jsonl` — Append-only JSONL chain containing `seq: 0`, `prev_receipt_hash: null`, and a canonical `receipt_hash`.
* `/tmp/hailab_forensic_demo/gate_passport.json` — Forensic passport sealed with `passport_sha256` and `witness_mac_sha256`, binding the ledger head hash and decision summary.

---

## 3. Run Independent Cryptographic Audit

Verify the generated passport against the external refusal ledger using `standalone_verifier.py`:

```bash
python3 -m tools.standalone_verifier \
  /tmp/hailab_forensic_demo/gate_passport.json \
  --witness-key-hex "$WITNESS_KEY_HEX" \
  --ledger-jsonl /tmp/hailab_forensic_demo/refusal_ledger.jsonl
```

### What the Verifier Checks
* **Independent Crypto (`independent_crypto`):** Validates schema structure, `passport_sha256`, `witness_mac_sha256`, and the embedded receipt chain inside the passport.
* **External Ledger (`external_ledger_verification`):** Recomputes every `receipt_hash` line-by-line, confirms `prev_receipt_hash` continuity, and verifies that the external ledger head matches `passport.ledger_head_hash`.
* **Baseline State (`frozen_baseline_valid`):** Confirms the repository baseline matches expected state (or reports drift explicitly if live files changed).

---

## 4. Tamper Detection Verification (Negative Audit)

To confirm the verifier rejects post-hoc manipulation, modify a single character in the ledger or passport and re-run the audit:

```bash
cp /tmp/hailab_forensic_demo/refusal_ledger.jsonl /tmp/hailab_forensic_demo/tampered_ledger.jsonl
sed -i 's/secret\.txt/public\.txt/' /tmp/hailab_forensic_demo/tampered_ledger.jsonl

python3 -m tools.standalone_verifier \
  /tmp/hailab_forensic_demo/gate_passport.json \
  --witness-key-hex "$WITNESS_KEY_HEX" \
  --ledger-jsonl /tmp/hailab_forensic_demo/tampered_ledger.jsonl
```

### Expected Result
* Exit code is **non-zero**.
* Output reports `"valid": false` with explicit failure reasons:
  * `RECEIPT_HASH_MISMATCH_LINE_1`
  * `LEDGER_HEAD_HASH_MISMATCH_WITH_PASSPORT`

---

## 5. Automated Structural & Concurrency Verification

Run the built-in vulnerability prober and full test suite to verify invariants across TOCTOU, replay storms, lock/symlink guards, and verifier tamper checks:

```bash
python3 -m tools.vulnerability_prober --output-format text --fail-on-exploitable
python3 -m unittest discover -s tools -p "test_*.py" -v
```
