# Trust Boundaries & Audit-Grade Evidence Model

**Applies to:** `hailab-fail-closed-engine-` (`HAI-Bench v4`, baseline commit `4052fcd`)

## 1. What This Engine Guarantees Today (In-Process Gate Layer)
- **Deterministic Policy Binding:** Every tool call is evaluated against a signed policy digest (`policy_sha256`). Any byte-level drift triggers immediate refusal (`DENY_WITH_VERIFIED_PASSPORT_AND_ZEROIZED_ARGS`).
- **Gate Enforcement:** Direct bypass attempts against `FailClosedMCPGate` are rejected prior to handler invocation.
- **Tamper-Evident Forensic Packaging:** Detected corruption transitions the supervisor to `LOCKED_DOWN` (`stop_signaled: true`, `zeroize_signaled: true`) and produces a hash-chained `.tar.gz` bundle verifiable offline via `Standalone Verifier`.
- **Controlled Buffer Zeroization:** Sensitive argument buffers (`4096 bytes`) explicitly managed by the engine are wiped in user space (`zeroize_p50: 818.131 µs`).

## 2. Explicit Non-Goals (Out of Scope for Standalone Python Runtime)
This reference implementation enforces controls at the **MCP gate and agent runtime layer**. By itself, it does **not** provide:
- Hardware-backed host isolation or protection against an adversary holding `root`/kernel privileges.
- Guarantee of event **completeness** if the host environment suppresses events before ledger ingestion without an external witness.
- Erasure of copies created outside the engine's controlled `ctypes` buffers (e.g., Python immutable `str`/`bytes` allocations prior to ingestion, OS page cache, swap, or kernel crash dumps).

## 3. Prerequisites for Audit-Grade Deployment
To elevate deployments from runtime enforcement to audit-grade evidence:
1. **Key Isolation:** Store policy-signing and bundle-sealing keys inside an HSM, TPM, or isolated signing service outside the agent's trust domain.
2. **Rollback & Time Assurance:** Pair the hash-chained ledger with an external monotonic counter and trusted timestamp authority.
3. **External Witnessing:** Mirror ledger commitments to an independent append-only witness log to prove completeness alongside integrity.
4. **Atomic Commit-Before-Execute:** Ensure ledger commitment completes durably before any side-effecting MCP tool handler is invoked, surviving abrupt termination (`SIGKILL` / power loss).
5. **Host Memory Hygiene:** Run with swap disabled, core dumps disabled (`ulimit -c 0`), and memory locking (`mlock`) enabled at the OS/container level.
