# Forensic Release Gate & Signed Forensic Audit Bundles

## 1. Overview & Architecture Boundaries
This document describes the fail-closed execution gate, forensic passport verification, and signed forensic audit bundle workflow built around the HAI Lab fail-closed architecture.

* **Frozen Baseline (`Zero-Touch`):** Core baseline modules in `src/` remain untouched; all gating, passport verification, signing, and bundle export tooling lives in `tools/` and `.github/workflows/`.
* **Fail-Closed Enforcement:** Unauthorized tool calls, unsafe path traversals, and prohibited commands are blocked before execution via `tools/mcp_fail_closed_gate.py`, appending ordered entries to a hash-chained refusal ledger.
* **Forensic Passport (`hailab.forensic_passport.v1`):** Captures refusal records, digest/MAC seal verification, and frozen baseline status so integrity can be independently audited.

## 2. Tooling in `tools/`
* `tools/mcp_fail_closed_gate.py`: JSON-RPC 2.0 gate enforcing allow/deny rules, maintaining the refusal hash chain, and emitting a sealed Forensic Passport.
* `tools/forensic_passport.py`: Core passport structure and verification routines (`verify_forensic_passport`).
* `tools/verify_forensic_passport.py`: Standalone CLI verifier returning exit code `0` for valid passports and `2` on validation or tamper failure.
* `tools/export_audit_bundle.py`: Packages the passport, refusal ledger, and verification report into a `.tar.gz` bundle indexed with `SHA-256` and signed with `Ed25519`.
* `tools/verify_audit_bundle.py`: Verifies `.tar.gz` archive path safety, `bundle_manifest.json`, file sizes, `SHA-256` digests, and signature/key checks (`0` when valid, `2` when fail-closed rejected).

## 3. Enterprise Value & Signed Forensic Audit Bundles
* **Deterministic Fail-Closed Enforcement:** Blocks unauthorized tool calls, unsafe paths, and prohibited commands before execution via `tools/mcp_fail_closed_gate.py`, while recording an ordered hash-chained refusal ledger.
* **Independent Third-Party Verification:** Exports a self-contained `.tar.gz` bundle via `tools/export_audit_bundle.py` containing the forensic passport, refusal ledger, and standalone verification report, indexed by `SHA-256` and signed with `Ed25519`.
* **Immediate Tamper Detection:** Any modification to bundled artifacts or verification against a non-matching public key fails closed in `tools/verify_audit_bundle.py` (`valid: false`, exit code `2`).
* **Frozen Baseline Integrity (`Zero-Touch`):** Keeps the frozen baseline core in `src/` untouched while isolating verification, signing, and bundle export inside `tools/` and CI gates.

## 4. Local & CI Verification Workflow

### Local Verification with Temporary Ed25519 Keys
```bash
WITNESS_HEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
PRIV_KEY="/tmp/hailab_ed25519.key"
PUB_KEY="/tmp/hailab_ed25519.pub"

# Generate temporary Ed25519 key pair for local verification
openssl genpkey -algorithm Ed25519 -out "$PRIV_KEY"
openssl pkey -in "$PRIV_KEY" -pubout -out "$PUB_KEY"

PYTHONPATH=. python3 tools/mcp_agent_demo.py \
  --repo-root . \
  --ledger /tmp/mcp_agent_demo_ledger.jsonl \
  --passport-out /tmp/mcp_agent_demo_passport.json \
  --witness-key-hex "$WITNESS_HEX"

PYTHONPATH=. python3 tools/verify_forensic_passport.py \
  /tmp/mcp_agent_demo_passport.json \
  --witness-key-hex "$WITNESS_HEX" \
  --live-repo-root .

PYTHONPATH=. python3 tools/export_audit_bundle.py \
  --passport /tmp/mcp_agent_demo_passport.json \
  --ledger /tmp/mcp_agent_demo_ledger.jsonl \
  --repo-root . \
  --witness-key-hex "$WITNESS_HEX" \
  --signing-key-pem "$PRIV_KEY" \
  --out /tmp/hailab_forensic_audit_bundle.tar.gz

PYTHONPATH=. python3 tools/verify_audit_bundle.py \
  /tmp/hailab_forensic_audit_bundle.tar.gz \
  --public-key-pem "$PUB_KEY"
```

### GitHub Actions Gate (`.github/workflows/forensic-release-gate.yml`)
Runs on `push` and `pull_request` to `main`:
1. Compiles Python verification and gate scripts under `tools/`.
2. Runs adversarial unit tests (`*adversarial*.py`).
3. Verifies the latest audit bundle and ledger when present.
4. Exercises `tools/mcp_fail_closed_gate.py` with allowed and disallowed JSON-RPC calls, verifies valid passport handling, and asserts fail-closed rejection on tampered passports.
