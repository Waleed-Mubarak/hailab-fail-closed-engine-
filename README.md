# HAI Lab Fail-Closed Engine

Deterministic zeroization and autonomous fail-closed security engine for critical infrastructure and resilient architectures.
## Quick Audit Check

```bash
bash tools/build_audit_fixtures.sh
Post-baseline verification: run python3 verify_audit_chain.py against a pinned environment (requirements.lock) as a supplementary check alongside the certified Scope A baseline (191928d0e5354d8686c664a9aaa20e7ca2d323df) without altering the attested commit.
```

---

## Architectural & Scope A Specifications

This repository implements the certified Scope A Baseline for autonomous fail-closed security, adhering strictly to the following core parameters:

* Core Functionality: Deterministic volatile key-material RAM zeroization and terminal state enforcement.
* Certified Baseline Commit: 191928d0e5354d8686c664a9aaa20e7ca2d323df (Phase 5 Gatekeeper standards).

> Note on Certification Boundaries: Features such as Hysteresis Suppression and Integrated SHA-256 state tracking are experimental/extension mechanisms and are not part of the certified Scope A Baseline.

---

## Security Boundaries & Scope Exclusions

* Scope A Coverage: Governs volatile memory scrubbing (ctypes), immediate process termination on unhandled breaches (os._exit(101)), and runtime state locking strictly within src/engine.py.
* Scope A Exclusions: The Scope A certificate explicitly excludes:
  * REQ-SCOPE-A-05: OS-level network isolation boundaries.
  * REQ-SCOPE-A-06: Low-level in-process runtime memory and attribute manipulation (e.g., object.__setattr__, closure or frame introspection, and ctypes overrides).
* General Exclusions: 
  * Physical RAM extraction and hardware/cold-boot attacks are strictly excluded from both Scope A and Scope B.
  * Multi-process isolation boundaries are addressed separately under Scope B development.

---

## Installation & Setup

Install the package directly from your local development environment:

pip install .

---

## Quickstart & Implementation

Protect critical runtime workflows and data processing using the certified engine core (src/engine.py):

```python
from src.engine import FailClosedEngine

# Initialize the certified engine core (Scope A Baseline)
engine = FailClosedEngine()

try:
    # Execute critical operations securely using the certified public API
    engine.execute_critical_operation()
except Exception:
    # Enforce immediate volatile buffer zeroization in the exception path
    engine.zeroize()
    assert engine.is_zeroized()

---

## License

This project is licensed under the MIT License:

MIT License

Copyright (c) 2026 HAI Lab

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Break-The-Gate Challenge

An open engineering challenge to stress-test deterministic fail-closed invariants, ledger integrity, and audit workflows in **HAI Lab Fail-Closed Engine** against the certified baselines and documented boundaries:

- **In Scope:**

  - Deterministic pre-execution refusal (`-32001`), path/target enforcement, and fail-closed ledger lock (`CORRUPTED_LEDGER_LOCKED`) on tampering or write failures.
  - Certified behavior within **Scope A** (`src/engine.py`, commit `191928d`) and **Scope B** (`src/scope_b/engine.py` on `x86_64` Linux, commit `59a98bc`), respecting partial **B1** coverage prior to zeroization.
- **Out of Scope:**
  - Kernel-level / `ring-0` attacks (**B3**),physical / cold-boot attacks (**B4**), external/live systems, unthrottled input flooding without invariant violation, or changes/architectures outside the certified commits and scope exclusions.
- **How to Submit:**
  - Open a GitHub Issue with the affected invariant or requirement ID, exact reproduction steps, expected vs. actual behavior, and environment/commit details. Reproducible findings within scope are credited and converted into regression tests.
- **Run & Verify Locally:**
  ```bash
  git clone [https://github.com/Waleed-Mubarak/hailab-fail-closed-engine-.git](https://github.com/Waleed-Mubarak/hailab-fail-closed-engine-.git)
  cd hailab-fail-closed-engine-
  pip install .
  python3 -m unittest tools.test_mcp_proxy -v
```
## Forensic Verification & Assurance

* **Threat Model & Boundaries:** See [`docs/FORENSIC_THREAT_MODEL.md`](docs/FORENSIC_THREAT_MODEL.md) for what the gate, hash-chained refusal ledger, forensic passport, execution seals, and standalone verifier prove or detect—and what lies outside a single-process local reference prototype.
* **End-to-End Workflow:** See [`docs/FORENSIC_WORKFLOW.md`](docs/FORENSIC_WORKFLOW.md) for reproducing a fail-closed refusal, running `tools.standalone_verifier`, verifying tamper detection, and executing structural/concurrency checks.
* **Bound Execution Seals:** Use `--execution-ledger` in `mcp_fail_closed_gate.py` to record bound execution receipts (`execution_seal` + witness commitment metadata) and `--execution-seals-jsonl` in `tools.standalone_verifier` to audit arguments, results, and `HMAC-SHA256` integrity independently.
