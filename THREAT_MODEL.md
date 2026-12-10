# THREAT MODEL & SECURITY ARCHITECTURE: SCOPE B (Revision 7)

## 1. System Boundaries & Trust Assumptions
This document establishes the threat model and adversary coverage boundaries for Scope B implementation. Scope B introduces process-level isolation to safeguard cryptographic key material and privileged operations independently of Scope A CPython runtime checks.

### Trust Assumptions
- **Host Kernel Integrity:** Linux kernel integrity is assumed (Adversary B3 excluded).
- **Physical Boundary Exclusions:** Physical access, hardware bus sniffing, and RAM cold-boot extraction are strictly excluded from both Scope A and Scope B.

---

## 2. Adversary Definitions & Attack Vectors

| Adversary ID | Threat Description & Boundary Coverage | System Mitigation Strategy |
| :--- | :--- | :--- |
| **B1 (Main Process Compromise)** | Partially in scope. Adversary controls CPython main process and attempts oracle decryption or unauthorized worker IPC calls. | Enforces strict IPC message allow-listing and unconditional post-zeroization refusal. Residual operational risk prior to zeroization is managed via bounded allow-lists. |
| **B2 (Worker Process Inspection)** | In scope. Main process or unprivileged local actor attempts to inspect worker memory, pkill worker, or dump core. | Dedicated worker UID/GID, PR_SET_DUMPABLE=0 enforcement, and mlockall memory locking. |
| **B3 (Kernel Exploitation)** | Excluded. | Assumed out of scope; relies on OS kernel isolation. |
| **B4 (Physical / Cold-Boot)** | Excluded. | Strictly excluded from both Scope A and Scope B; requires dedicated hardware security boundary. |

---

## 3. Mandatory Worker Initialization & Privilege-Transition Sequence
To prevent privilege escalation or capability bypass, the worker startup sequence strictly enforces the following six-step initialization order:

1. **Memory Locking:** Invoke `mlockall(MCL_CURRENT | MCL_FUTURE)` to lock sensitive buffers into RAM. If `mlockall` fails (e.g., insufficient `RLIMIT_MEMLOCK`), worker startup **halts immediately**. Host swap must be disabled or verified encrypted.
2. **UID/GID Transition:** Drop root privileges and transition to a dedicated non-root User ID/Group ID distinct from the main application process.
3. **Capability Stripping:** Completely clear capability bounding sets, strictly verifying `CapEff = 0` and `CapBnd = 0` via `/proc/self/status`.
4. **Process Dumpable State:** Set and verify `PR_SET_DUMPABLE = 0` to block core dumps and ptrace inspection.
5. **Privilege Restriction:** Apply `PR_SET_NO_NEW_PRIVS` to prevent gaining privileges via execve.
6. **Seccomp Filtering:** Enforce the restrictive seccomp allow-list. Unauthorized system calls trigger immediate kernel termination via `SECCOMP_RET_KILL_PROCESS`.

---

## 4. Execution Invariants & Fault Domain Handling
- **Controlled Anomaly Handling (INV-B-01):** Under detected application errors or clean shutdown triggers, the worker MUST first execute deterministic volatile memory scrubbing/zeroization (0x00), followed by `sys_exit_group`.
- **Abrupt Signal Failure & Memory Faults (INV-B-02):** Under abrupt signal failures (e.g., `SIGKILL`, `SIGSEGV`, `SIGBUS`), scrubbing is provided on a best-effort basis. Audit records for `SIGKILL` or unhandled signals must be generated and preserved by an external, surviving parent monitor or dedicated logging sink.

---

## 5. Watchdog Architecture & Failure Domain (A3 Resolution)
- **Dedicated Watchdog Process:** The watchdog operates as an **independent, dedicated watchdog process** (completely separate from the worker daemon process).
- **Failure Domain & Detection:** It runs under a dedicated restricted UID to monitor worker main-loop stalls or unexpected worker termination.
- **Containment Action:** If a main-loop stall or heartbeat timeout is detected, the dedicated watchdog process issues explicit containment signals (`SIGKILL`) to terminate the stalled worker and notifies the main runtime to fail-closed.
- **Watchdog Failure:** If the watchdog process itself fails or dies, the worker detects parent/monitor disconnection on its control channel and immediately triggers zeroization and self-termination.

---

## 6. Unified Acceptance Criteria Matrix (A2 Restoration)

| Requirement ID | Adversary Attack Vector | Expected System Reaction | Evidence Artifact / Proof |
| :--- | :--- | :--- | :--- |
| REQ-SCOPE-B-01 | Compromised main process attempts oracle decryption or unauthorized IPC calls | Worker enforces allow-list and unconditionally refuses requests post-zeroization | Execution test verifying OPERATION_REFUSED response |
| REQ-SCOPE-B-02 | Main process attempts signaling/inspecting worker under distinct UID (PR_SET_DUMPABLE=0) | OS denies signal transmission / memory read (EPERM) | Process signal isolation verification test logs |
| REQ-SCOPE-B-03 | Unauthorized system call execution inside worker process | Kernel terminates process immediately via SECCOMP_RET_KILL_PROCESS | Seccomp filter validation test logs |
| REQ-SCOPE-B-04 | Abrupt crash of main CPython interpreter process | Worker detects socket EOF/PDEATHSIG and zeroizes memory | Process crash integration test logs |
| REQ-SCOPE-B-05 | Privilege drop or capability verification bypass attempt | Startup halts immediately if CapEff > 0 or CapBnd > 0 | /proc/self/status capability audit log |
| REQ-SCOPE-B-06 | Memory swap exposure or replica leakage attempt | mlockall failure halts startup immediately; Swap disabled or encrypted | Memory lock verification and mlockall failure test logs |
| REQ-SCOPE-B-07 | Asynchronous worker stall or unresponsive loop | Independent dedicated watchdog process detects timeout and triggers containment | Watchdog isolation and termination test logs |

---

## Phase 5 Certification Baselines & Citation Boundaries

This section documents the certified baselines and mandatory scope boundaries for **Hailab Fail-Closed Engine** (`github.com/Waleed-Mubarak/hailab-fail-closed-engine-`), kept strictly separate from newer or uncertified changes.

### Certified Baselines
- **Phase 5 — Scope A (Application-Level Assurance):** Certified on **26 October 2026** at commit `191928d0e5354d8686c664a9aaa20e7ca2d323df` (equivalent baseline `a864d2f2f51959cc2906ca919419e21206d667ca` differing only in `RELEASE_NOTES.md`; `src/engine.py` SHA-256: `c0f64348d21b5d13f7c3bd492f363ef4089f918f7f64e7e17742cc080ec77578`; archive SHA-256: `c9f1588be72b42170047f58559ef56e54687a620291ecb01bb76d666910e2698`). Covers volatile key-material zeroization (`REQ-SCOPE-A-01`), registry lifecycle isolation across 200 identity-recycling iterations (`REQ-SCOPE-A-02`), denial of protected operations post-zeroization (`REQ-SCOPE-A-03`), and fail-closed enforcement (`REQ-SCOPE-A-04`, including `os._exit(101)`). Excludes OS-level network controls (`REQ-SCOPE-A-05`) and low-level in-process, privileged, or physical attacks (`REQ-SCOPE-A-06`).
- **Phase 5 — Scope B (OS-Level Privilege & Isolation Layer):** Certified on **14 November 2026** at commit `59a98bcf5c9c55454e750fe4d8a136235803717c` (`src/scope_b/engine.py` SHA-256: `802a45c458ba3d65b0ed73b9615b8636d06437db971b69f4a9f3bd663ad48f69`; archive SHA-256: `d41add5d80afael63b85a6adc3daa2b9d09c985a632a7f9422999fa146bb1bf7`) against requirements frozen at commit `22076ed` (`THREAT_MODEL.md` `159a52f8`; `SCOPE_B_REQUIREMENTS.md` `2e35f972`) on **x86_64 Linux**. Covers `REQ-SCOPE-B-01` through `REQ-SCOPE-B-07` (worker-only key generation and post-zeroization `OPERATION_REFUSED`, UID `65534` and `PR_SET_DUMPABLE = 0` with `/proc/<pid>/mem` read denial, `seccomp-bpf` with `SECCOMP_RET_KILL_PROCESS` / `SIGSYS`, `PR_SET_PDEATHSIG(SIGKILL)`, privilege and capability stripping with `CapEff = CapBnd = 0` and `PR_SET_NO_NEW_PRIVS`, `mlockall` memory locking, and a dedicated watchdog process under UID `65534`).

### Mandatory Citation & Validity Rules
- **Partial B1 Scope:** Adversary **B1** (in-process compromise in the main process) is only **partially** in scope under Scope B. Key confidentiality and post-zeroization refusal hold, while a compromised main process can still invoke allow-listed operations while the worker is active prior to zeroization. Any public reference to Scope B must carry this B1 partial-scope note.
- **Explicit Exclusions & Architecture Limit:** Adversaries **B3** (kernel / ring-0) and **B4** (physical / cold-boot) are excluded and require OS-vendor assurance or TEE/HSM respectively. Scope B's `seccomp` filter is specific to `x86_64` (`AUDIT_ARCH_X86_64`), and other architectures require their own filter and re-verification.
- **Commit, Hash & Certificate Independence:** Validity applies strictly to the certified commits, file/archive SHA-256 digests, and platform above. Any change to certified code/tests or build on another architecture requires re-verification, and Scope B certification does not alter or extend the Scope A certificate.
