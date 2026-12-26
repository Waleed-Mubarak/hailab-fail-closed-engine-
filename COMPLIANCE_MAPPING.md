# Regulatory & Governance Compliance Mapping

**Project:** `hailab-fail-closed-engine-` (HAI Lab)  
**Scope & Boundary:** Laboratory / demonstration reference mapping (`LAB / DEMO`, `SRC_IMMUTABLE=1`). This document maps technical mechanisms and verification artifacts to European Cyber GRC controls; formal regulatory attestation or certification requires organizational policies, key custody procedures, and independent third-party assessment outside the runtime host.  
**Purpose:** Translating deterministic fail-closed engineering and cryptographic evidence verification into verifiable European Cyber GRC controls.

---

## 1. Control Matrix (NIS2, EU AI Act, ISO/IEC 27001:2022)

| Framework / Regulation | Control / Article | Governance Requirement | Engine Mechanism (`hailab-fail-closed-engine-`) | Verifiable Proof / Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **EU NIS2 Directive** | **Art. 21(2)(b)**<br>Incident Handling | Rapid containment and deterministic isolation upon anomaly or tampering | State transition to `ISOLATED_LOCKDOWN` + `FailClosedMCPGate` refusal enforcement | `RefusalProofLedger` & `/forensic/summary` |
| **EU NIS2 Directive** | **Art. 21(2)(h)**<br>Cryptography & Key Hygiene | Protection of sensitive secrets and key material during compromise | Volatile RAM `mlock` pinning + cryptographic zeroization (`memset 0x00`) prior to `munlock` | `Execution Seal` & RAM zeroization telemetry |
| **EU AI Act** | **Art. 12**<br>Record-Keeping | Automatic, tamper-evident logging of autonomous agent actions and refusals | Hash-chained append-only audit trail (`SHA-256`) and deterministic refusal ledger | `audit_log` chain verification (`VERIFIED`) |
| **EU AI Act** | **Art. 14**<br>Human Oversight | Technical containment, override, and inspection hooks for supervised execution (paired with SOPs & authorization) | Multi-Party Authorization (MPA) + Frozen Worker Supervisor (`FAIL-CLOSED TERMINATE`) | `/supervisor/status` & `Forensic Passport` |
| **ISO/IEC 27001:2022** | **Annex A.8.15**<br>Logging | Production, protection, and integrity verification of event logs | Offline fixture & tamper verification (`TAMPER_DETECTED=1`) + immutable source check | `bash tools/build_audit_fixtures.sh` (`SRC_IMMUTABLE=1`) |
| **ISO/IEC 27001:2022** | **Annex A.8.24**<br>Use of Cryptography | Cryptographic authentication and integrity of exported audit evidence | `Ed25519` signed `.tar.gz` forensic bundles + `AES-GCM` sealed black-box snapshots | `Standalone Verifier` & `/api/bundles/verify/*` |

---

## 2. Verification Notes & Evidence Boundaries

* **Lab vs. Production Integrity:** Live audit log digests use a 16-hex-character SHA-256 prefix for fast local chain checks, whereas exported forensic bundles rely on full `Ed25519` signatures and artifact digests.
* **Source Immutability:** Dashboard and read-only copilot additions (`/api/copilot`) stay outside `src/` so `SRC_IMMUTABLE=1` remains intact during fixture runs.

---

## 3. 3-Minute Live Audit Walkthrough (For GRC & Technical Reviewers)

1. **Verify Baseline Integrity:** Run `bash tools/build_audit_fixtures.sh` to confirm all 12 telemetry/signature checks pass (`OK`), tamper detection triggers (`TAMPER_DETECTED=1`), and source code immutability holds (`SRC_IMMUTABLE=1`).
2. **Trigger Deterministic Containment:** Launch the local dashboard (`python3 app.py`), inject a tamper fault, and trigger `EMERGENCY PANIC (FAIL-CLOSED)` to observe the *Seal-Before-Scrub* sequence (`.enc` black-box sealed first, RAM zeroized second, pages unlocked third).
3. **Independent Verification:** Generate a `Forensic Passport` and verify an `Ed25519`-signed bundle offline via the verifier endpoint/CLI using an out-of-band public key rather than trusting the runtime host.
