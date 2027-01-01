# HAI Lab Pre-Audit Verification Pack — Index

This index maps the existing repository artifacts into a reproducible pre-audit verification workflow for engineering, AppSec, GRC, and AI governance reviewers.

## Scope & Boundary Separation
- **Scope A (Frozen Engine Baseline — `191928d0e5354d8686c664a9aaa20e7ca2d323df`):** Deterministic fail-closed transitions, memory zeroization, and tamper-evident audit controls.
- **Scope B (Acceptance & Dependencies — `59a98bcf5c9c55454e750fe4d8a136235803717c`):** Process boundary and operational requirements defined in `SCOPE_B_REQUIREMENTS.md` (Revision 7), evaluated independently from Scope A.
- **Boundary Rules:** Explicit control boundaries and out-of-scope exclusions documented in `docs/AUDIT_BOUNDARIES.md`.

## Recommended Reviewer Reading Order
1. **Boundaries & Threat Model**
   - `SCOPE_B_REQUIREMENTS.md` (root)
   - `docs/AUDIT_BOUNDARIES.md`
   - `docs/FORENSIC_THREAT_MODEL.md`
   - `docs/ENTERPRISE_GRC_ARCHITECTURE.md`
2. **Protocol & Operations**
   - `docs/FAIL_CLOSED_PROTOCOL.md`
   - `docs/FORENSIC_WORKFLOW.md`
   - `docs/FORENSIC_RUNBOOK.md`
   - `docs/API_Documentation.md`
3. **Reproducibility & Evidence**
   - `docs/REPRODUCE.md`
   - `docs/evaluation/` (raw test and scenario outputs)
   - `docs/PROOF_REPORT.md`
4. **Client / Auditor Export**
   - `docs/generate_framework_pdf.py` (generates the portable architecture/evidence PDF deliverable)

## Pre-Audit Engagement Mapping (5-Day Review)
- **Days 1–2:** Scope confirmation, boundary mapping (`AUDIT_BOUNDARIES.md`, `SCOPE_B_REQUIREMENTS.md`), and threat-model alignment (`FORENSIC_THREAT_MODEL.md`).
- **Days 3–4:** Controlled reproduction runs (`REPRODUCE.md`), evidence collection (`docs/evaluation/`), and log/state integrity checks (`FORENSIC_WORKFLOW.md`, `FORENSIC_RUNBOOK.md`).
- **Day 5:** Evidence synthesis (`PROOF_REPORT.md`), PDF bundle generation (`generate_framework_pdf.py`), and auditor handoff notes.

## Integrity & Attestation Notes
- Keep raw evaluation outputs and generated PDFs paired with commit hashes and UTC timestamps.
- Explicitly separate verified control behavior from unverified or out-of-scope infrastructure layers.
- This verification pack supports independent technical readiness assessments and does not constitute a formal institutional certification.
