# Architecture Decision Records (ADR) — FHIR 4sure

This directory records the locked architectural, clinical-safety, cryptographic, and governance decisions for **FHIR 4sure** — a **Reference Architecture & RUO HL7 FHIR R4B Pseudonymization & Eponym-Safe Privacy Proxy** between internal healthcare systems (EHR / HIS) and external language models, paired with a deterministic **Policy-as-Code CI/CD Release Gate**.

> **Regulatory & Scope Framing**: FHIR 4sure performs **ephemeral pseudonymization under GDPR Art. 4(5)**, not irreversible anonymization. It is **not** a Medical Device under EU MDR and does **not** perform clinical decision support.

## ADR Index

| ID | Title | Status | Scope | Linked Hazard IDs |
| :--- | :--- | :--- | :--- | :--- |
| [ADR-0001](0001-dual-architecture-privacy-focus.md) | Dual Architecture (Runtime Proxy + CI Gate) & Privacy Focus | Accepted | Product scope, removal of legacy scribe grading, CI gate alignment | `H-09`, `H-10` |
| [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md) | Official HL7 FHIR R4B Compliance & Hidden Vector Scrubbing | Accepted | `fhir.resources` (R4B), dual ingestion, XHTML/Base64, fail-closed binaries | `H-02`, `H-07`, `H-09` |
| [ADR-0003](0003-ephemeral-stateless-pseudonymization-and-aead.md) | Ephemeral Stateless Pseudonymization & AEAD `sealed_context` | Accepted | GDPR Art. 4(5), date-shifting, SDK + FastAPI pass-through & 2-step AEAD | `H-06`, `H-08` |
| [ADR-0004](0004-deterministic-first-cascade-and-pluggable-local-ner.md) | Deterministic-First Cascade & Pluggable Local NER | Accepted | Anchors, checksums (NISS/NIR/NHS/SSN), FR/EN eponym lexicon, `NerDetector` | `H-01`, `H-03`, `H-10` |
| [ADR-0005](0005-span-selective-collision-resolution-and-provenance-audit.md) | Span-Selective Collision Resolution & Provenance Audit | Accepted | `PII`/`CLINICAL_EPONYM`/`AMBIGUOUS` arbiter, `[REDACTED_AMBIGUOUS]`, span audit | `H-01`, `H-03`, `H-04` |
| [ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md) | `strict_safe_harbor`, Clinical Integrity Guard & Kind-Only Ops | Accepted | Quasi-identifiers, ratio/dosage/negation protection, kind-only JSON logs, Docker | `H-05`, `H-07`, `H-08` |
| [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md) | Deterministic Eval Gate & ISO 14971-Inspired Risk Governance | Accepted | Zero-PII provenance manifest, 6 blocking gate metrics, synthetic dataset | `H-01`..`H-10` |
| [ADR-0008](0008-eu-gdpr-minimization-and-pseudonymization-domain.md) | EU GDPR Data Minimization (`eu_gdpr_minimization`) & EDPB 01/2025 Domain | Accepted | Default EU profile, omitted `birthDate` + lossless roundtrip, `[AGE_*]` brackets, `purpose`, `INAMI`/`RPPS`/`FINESS` | `H-01`, `H-05`, `H-06`, `H-08`, `H-10` |

## Dependency Graph

```mermaid
flowchart TD
    ADR1["ADR-0001: Dual Architecture and Privacy Focus"] --> ADR2["ADR-0002: HL7 FHIR R4B and Hidden Vectors"]
    ADR1 --> ADR7["ADR-0007: Deterministic Eval Gate and Risk Governance"]
    ADR2 --> ADR3["ADR-0003: Ephemeral Stateless Pseudonymization and AEAD"]
    ADR2 --> ADR4["ADR-0004: Deterministic-First Cascade and Local NER"]
    ADR4 --> ADR5["ADR-0005: Span-Selective Collision Resolution and Audit"]
    ADR3 --> ADR6["ADR-0006: Safe Harbor, Clinical Integrity, and Kind-Only Ops"]
    ADR5 --> ADR6
    ADR6 --> ADR8["ADR-0008: EU GDPR Minimization and EDPB 01/2025 Domain"]
    ADR3 --> ADR8
    ADR4 --> ADR8
    ADR5 --> ADR7
    ADR6 --> ADR7
    ADR8 --> ADR7
```

## Related Governance & Implementation Documents

- [Technical Specification (`SPEC.md`)](../SPEC.md)
- [Risk & Governance Matrix (`GOVERNANCE.md`)](../GOVERNANCE.md)
