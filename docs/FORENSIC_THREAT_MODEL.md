Forensic Threat Model & Assurance Boundaries
1. Scope & Objective
This document defines what the fail-closed execution gate, hash-chained refusal ledger, forensic passport, and standalone verifier (FULL_CRYPTOGRAPHIC_AUDIT) are designed to prove or detect—and what lies outside their threat model.
The objective is to ensure that refused or bound tool invocations leave tamper-evident, independently verifiable artifacts rather than relying solely on mutable application logs.
2. Assets & Trust Boundaries
• Refusal Ledger (jsonl): Append-only sequence of refusal/zeroization receipts linked via seq, prev_receipt_hash, and receipt_hash, guarded by file locking, symlink rejection, and monotonic identity/watermark checks.
• Witness Commitment & Execution Seal: Pre-execution single-use commitment and HMAC-SHA256 binding across tool name, canonical arguments, policy digest, session call index, and execution result.
• Forensic Passport & Audit Bundle: Signed/hashed snapshot binding ledger head state, baseline status, and verification metadata for external inspection by standalone_verifier.py.
• Trust Boundary Note: This is a single-process, local-file reference prototype. It is not a substitute for hardware-isolated sandboxing, remote tamper-evident storage, or enterprise KMS/HSM key management in production.
3. Threats Detected by Design
• Receipt or Chain Tampering: Modifying a receipt payload, altering receipt_hash, breaking prev_receipt_hash, reordering entries, or mismatching ledger_head_hash against the passport.
• Ledger Rollback, Swap, or Identity Drift: Replacing the ledger file, swapping inodes unexpectedly, regressing sequence/watermark state, or pointing to a symlink target.
• Passport or MAC Forgery: Altering passport fields or witness_mac_sha256 without a valid witness key.
• Execution Drift & Replay: Reusing a consumed commitment, mutating arguments after commitment (TOCTOU), injecting external commitments in RPC parameters, or executing when baseline/policy checks fail.
4. Threats Outside Prototype Scope
• Compromised Host OS or Kernel: A privileged attacker on the host can intercept memory, modify binaries, or bypass local filesystem assumptions.
• Witness Key Exposure: Anyone holding the witness key can compute valid MACs for forged states; production deployments require dedicated key custody (e.g., KMS/HSM).
• High-Throughput Network or Multi-Host Distributed Ordering: The prototype focuses on local tool execution and forensic verification, not distributed consensus or line-rate network protocol monitoring.
5. Verification Workflow
1. Reproduce or capture the refusal/execution state and generate the forensic passport (passport.json) alongside the refusal ledger (ledger.jsonl) and audit bundle if exported.
2. Run standalone_verifier.py independently against the passport and ledger in FULL_CRYPTOGRAPHIC_AUDIT mode.
3. Inspect both independent cryptographic checks (structure_valid, passport_digest_valid, witness_mac_valid, embedded_chain_valid) and ledger/baseline checks before accepting an artifact as intact.
