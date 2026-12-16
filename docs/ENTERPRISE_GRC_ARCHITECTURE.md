# Enterprise GRC Architecture — Fail-Closed MCP Gate

## 1. Purpose and Scope
This document defines the Governance, Risk, and Compliance (GRC) operating model for **Fail-Closed MCP Gate** in enterprise environments where autonomous agents or automated systems invoke tools and external resources.

Core design principle: **Cryptographic verification and deterministic fail-closed enforcement at every execution boundary**, while keeping core engine execution isolated and auditable.

---

## 2. Governance and Accountability Structure
Technical enforcement alone does not establish enterprise governance. Deployment requires explicit ownership across five domains:
* **System Owner:** Responsible for availability, runtime integrity, fail-closed lock recovery procedures, and configuration baseline.
* **Business Process Owner:** Defines permitted business workflows, operational thresholds, and exception justification criteria.
* **Risk Owner:** Owns residual risk acceptance, risk appetite alignment, and escalation of high-severity anomalies.
* **Authorization & Policy Owner:** Approves tool exposure scopes, identity bindings, and policy rules governing execution commitments.
* **Independent Assurance / Internal Audit:** Reviews ledger integrity, key segregation, bypass attempts, and control effectiveness independently of runtime operators.

---

## 3. Target Enterprise GRC Architecture
The gateway operates within a layered enterprise control model:
1. **AI Agents & Automated Systems Layer:** Initiates tool requests with caller identity, session context, and target parameters.
2. **Fail-Closed MCP Gate Layer:** Validates identity/policy bindings, enforces single-use execution commitments, prevents replay and TOCTOU drift, zeroizes sensitive inputs on refusal/error, and records tamper-evident audit entries.
3. **Enterprise Control Layer:** Enforces policy management, risk-based approvals, human-in-the-loop sign-off for critical actions, segregation of duties (SoD), and transaction/operational limits.
4. **Controlled Tool Execution Layer:** Ensures tool handlers are invoked only through authorized control paths—never directly or via unverified aliases.
5. **Independent Assurance & Evidence Layer:** Exports append-only / witness-verified audit evidence, runs external verification checks, and produces recurring KRI/compliance reports.

---

## 4. Remediation Plan for Critical Enterprise Gaps
* **A. Audit Ledger Independence:** Pair hash-chained local logs with external append-only / witness storage, restricted retention policies, and out-of-band integrity verification so a single administrative compromise cannot erase or rewrite history.
* **B. Cryptographic Key Management:** Enforce full key lifecycle governance (generation, protected storage, rotation, revocation, and separation of duties) using dedicated KMS/HSM controls rather than static or co-located secrets.
* **C. Identity and Access Management (IAM):** Bind authorization decisions to the calling principal, delegated authority scope, target resource, operation sensitivity, and applicable limits—not agent identity alone.
* **D. Elimination of Direct Execution Outside the Gateway:** Enforce architectural isolation and automated static checks (such as `tools/check_no_direct_handler_call.py`) so `TOOL_HANDLERS` cannot be bypassed directly or aliased outside controlled paths.
* **E. Controls for Authorized-but-Harmful Actions:** Layer risk-based guardrails above authorization checks, including value/impact thresholds, mandatory human approval for high-impact operations, recipient/target verification, and data-loss prevention (DLP).

---

## 5. Key Risk and Control Indicators (KRIs)
Tracked via `tools/grc_kri_report.py` and governance reviews:
* **Unauthorized Execution Rate:** Executed actions lacking valid authorization or execution commitment proof.
* **Policy Violation Rate:** Requests breaching defined policy or scope boundaries.
* **Gateway Bypass Attempts:** Detected direct handler access, aliasing, or unguarded invocation attempts.
* **Evidence Integrity Failures:** Hash mismatches, signature/MAC failures, corrupted entries, or ledger anomalies.
* **Refusal / False Rejection Rate:** Refused actions monitored to distinguish legitimate blocks from false positives.
* **Critical Action Human Approval Rate:** Compliance rate for required human approvals on high-risk operations.
* **Control Failure Rate:** Runtime control or fail-closed lock/execution errors relative to total events.
