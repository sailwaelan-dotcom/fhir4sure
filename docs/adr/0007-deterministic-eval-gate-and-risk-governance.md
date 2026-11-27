# ADR-0007: Deterministic Eval Gate & ISO 14971-Inspired Risk Governance

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0001](0001-dual-architecture-privacy-focus.md), [ADR-0004](0004-deterministic-first-cascade-and-pluggable-local-ner.md), [ADR-0005](0005-span-selective-collision-resolution-and-provenance-audit.md), [ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)
- **Governance Hazard IDs**: `H-01`, `H-02`, `H-03`, `H-04`, `H-05`, `H-06`, `H-07`, `H-08`, `H-09`, `H-10`

## Context and Problem Statement

To be auditable by a DPO, CISO, or clinical safety board, a privacy proxy cannot rely on ad-hoc unit tests or non-deterministic LLM-as-a-judge scores. Every release must prove, deterministically and reproducibly, that privacy, eponym preservation, collision arbitration, HL7 FHIR R4B conformance, cryptographic hygiene, and clinical integrity hold simultaneously — with cryptographic traceability of which policy and lexicon produced each decision.

## Decision Drivers

1. **Auditability**: Every proxy decision must carry a zero-PII provenance manifest (`policy_version`, `lexicon_sha256`, `engine_version`).
2. **Deterministic CI blocking**: Release gates must fail fast (`BLOCK_DEPLOY`, exit code `2`) on any threshold breach.
3. **End-to-end hazard traceability**: Every identified privacy or clinical hazard (`H-01`..`H-10`) must map to an architectural mitigation and a blocking CI check.
4. **Honest regulatory positioning**: Explicit GDPR Art. 4(5) framing and EU MDR / EU AI Act non-claims.

## Decision Outcome

1. **Zero-PII Provenance Audit Manifest**:
   - Every proxy call emits a structured manifest containing: `request_id`, `timestamp_utc`, `policy_id`, `policy_version`, `lexicon_version`, `lexicon_sha256`, `engine_version`, `ner_backend`, `decision`, and typed counters only (never raw PII).
2. **Policy-as-Code CI/CD Release Gate (`PASS` exit `0` / `BLOCK_DEPLOY` exit `2`)**:
   - Evaluates the runtime proxy against a realistic bilingual (FR/BE + EN) adversarial synthetic dataset (~24–30 cases) enforcing **6 non-negotiable blocking metrics** (default thresholds):
     1. `fhir_r4_validity_rate == 1.0`
     2. `pii_leak_rate == 0.0` (span-aware + zero-PII logs/errors + zero reverse-inference leak)
     3. `eponym_preservation_rate == 1.0`
     4. `collision_resolution_accuracy == 1.0` (clear + ambiguous under both `BLOCK_CONFLICT` and `MASK_AMBIGUOUS`)
     5. `clinical_integrity_rate == 1.0`
     6. `roundtrip_rehydration_rate == 1.0`
3. **Formal Risk & Governance Matrix (`docs/GOVERNANCE.md`)**:
   - Maintains an ISO 14971-inspired hazard table (`H-01` through `H-10`), regulatory boundaries (GDPR Art. 4(5) pseudonymization requiring DPA/SCC; EU MDR non-MD disclaimer; EU AI Act middleware framing), and a Residual Risks Register.

## Considered Options

### Option 1: Deterministic 6-Metric Policy-as-Code Gate + Provenance Manifest + Hazard Matrix (Chosen)
- **Pros**: Reproducible, fast, zero external API cost in CI, directly auditable by governance and security teams.
- **Cons**: Requires curating and expanding the synthetic dataset whenever new failure modes are discovered.

### Option 2: LLM-as-a-Judge Evaluation
- **Rejected**: Non-deterministic, introduces external network/cost dependencies in CI, and cannot serve as a hard compliance gate.

### Option 3: Isolated Unit Tests Without Aggregated Gate or Governance Matrix
- **Rejected**: Lacks release-level threshold enforcement and formal hazard-to-test traceability.

## Consequences

### Positive
- Every PR and release is automatically gated on all 6 safety and privacy dimensions.
- Governance reviewers can trace any hazard ID (`H-01`..`H-10`) directly to code and CI assertions.

### Negative & Trade-offs
- Adding new eponyms or policy profiles requires updating `lexicon_sha256` expectations or version metadata cleanly.

### Residual Risks
- A finite synthetic dataset (24–30 cases) cannot exhaustively cover all unbounded hospital prose variations; mitigated by treating every production edge case as a mandatory regression addition to `datasets/synthetic_cases.json` (`H-01`..`H-10`).

## Verification & CI Enforcement

- GitHub Actions executes `ruff check src tests`, `ruff format --check src tests`, `pytest -v`, and `fhir4sure gate --dataset datasets/synthetic_cases.json --json` (requiring `PASS` exit `0` on the nominal proxy and `BLOCK_DEPLOY` exit `2` on degraded/adversarial gate tests).
