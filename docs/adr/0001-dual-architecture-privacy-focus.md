# ADR-0001: Dual Architecture (Runtime Proxy + CI Gate) & Privacy Focus

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md)
- **Governance Hazard IDs**: `H-09`, `H-10`

## Context and Problem Statement

The initial repository scaffold (`v0`) implemented an offline post-extraction evaluation harness for clinical scribes (checking `CRITICAL_ALLERGY_OMISSION`, `CRITICAL_RED_FLAG_OMISSION`, `DOSAGE_MISMATCH`, `NEGATION_FLIP`, and scribe hallucinations). That scope does not address the target product: a **Reference Architecture & RUO privacy intermediary** sitting between an internal healthcare system (EHR / HIS) and an external language model, capable of pseudonymizing payloads into **HL7 FHIR R4B** while preserving clinical eponyms (e.g., *Bristol*, *Fitzpatrick*, *Takotsubo*, *Cushing*) and safely arbitrating collisions when a patient or location shares a name with an eponym.

Keeping legacy clinical-scribe grading mixed into the same repository creates severe scope dilution, conflicting schema assumptions, and false safety signals. At the same time, deploying a runtime privacy proxy without a deterministic Policy-as-Code CI gate invites silent regressions whenever rules, lexicons, or parsers change.

## Decision Drivers

1. **Product clarity**: One coherent mission — outbound/roundtrip HL7 FHIR R4B privacy mediation with clinical eponym safety.
2. **Production safety**: Zero silent regressions in PII detection, eponym preservation, collision handling, or clinical integrity across releases.
3. **Clinical AI safety without scope creep**: Protect clinical meaning *under pseudonymization* (ratios, scores, dosages, negations) without re-implementing a full clinical-scribe NLP grader.
4. **Portfolio & engineering rigor**: Clean separation between runtime mediation (`proxy`, `api`) and deterministic verification (`eval`, `gate`).

## Decision Outcome

We adopt a **Dual Architecture** dedicated exclusively to **HL7 FHIR R4B pseudonymization, eponym preservation, and collision resolution**:

1. **Runtime Privacy Proxy**: Python SDK and FastAPI microservice mediating traffic between internal systems and external models.
2. **Deterministic Eval Harness & Policy-as-Code CI Gate**: An automated evaluation suite and release gate (`PASS` / `BLOCK_DEPLOY`) that continuously stress-tests the runtime proxy against adversarial bilingual (FR/BE + EN) synthetic cases.
3. **Full removal of legacy scribe-grading scope**: Remove the `v0` clinical-scribe evaluators (`CRITICAL_ALLERGY_OMISSION`, `CRITICAL_RED_FLAG_OMISSION`, `DOSAGE_MISMATCH`, `HALLUCINATED_MEDICATION`, `HALLUCINATED_CONDITION`, `NEGATION_FLIP`) and legacy non-standard FHIR models.
4. **Patient-safety bridge**: Retain clinical safety inside the privacy boundary via a dedicated `clinical_integrity_rate` invariant ([ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)), ensuring pseudonymization never corrupts clinical values.

## Considered Options

### Option 1: Dual Architecture with Surgical Privacy Focus (Chosen)
- **Pros**: Clear single responsibility; runtime proxy is continuously gated by deterministic CI checks; `clinical_integrity_rate` covers patient safety cleanly.
- **Cons**: Requires replacing the `v0` scaffold rather than incrementally patching it.

### Option 2: Pure Runtime Proxy Without CI Eval Harness
- **Rejected**: Unacceptable risk of silent PII leaks or eponym over-redaction when updating regexes, lexicons, or FHIR traversals.

### Option 3: Bidirectional Gateway (Outbound Privacy + Inbound Scribe Clinical Grading) in v1
- **Rejected**: Doubles surface area, mixes two distinct problem domains, and delays production-grade privacy mediation.

### Option 4: Offline Evaluation Harness Only (No Runtime Proxy)
- **Rejected**: Fails the core requirement of providing a deployable intermediary between internal systems and external models.

## Consequences

### Positive
- 100% alignment between runtime modules, synthetic test cases, governance hazards, and CI release gate metrics.
- Eliminates misleading `v0` artifacts and non-standard FHIR schemas.

### Negative & Trade-offs
- Breaks backward compatibility with `v0` stub signatures (`evaluate_case` / `GatePolicy` from `v0` are superseded).

### Residual Risks
- Inbound clinical validation of external model outputs (e.g., hallucinated diagnoses) is explicitly out of scope for `v1` and must be handled downstream by EHR/clinician review workflows (`H-09`, `H-10`).

## Verification & CI Enforcement

- CI runs `ruff check src tests`, `ruff format --check src tests`, `pytest -v`, and `fhir4sure gate --dataset datasets/synthetic_cases.json --json`.
- Every module in `src/fhir4sure/` maps directly to either runtime mediation or deterministic gate verification.
