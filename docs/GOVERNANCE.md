# Risk & Governance Matrix — FHIR 4sure

This document establishes formal risk traceability, regulatory boundaries, and residual-risk accountability for **FHIR 4sure**, inspired by **ISO 14971** risk management principles applied to clinical privacy middleware.

---

## 1. Regulatory Boundaries & Non-Claims

| Domain | Position | Operational Requirement |
| :--- | :--- | :--- |
| **GDPR Art. 4(5) — Pseudonymization** | FHIR 4sure performs **ephemeral pseudonymization**, not irreversible anonymization. Reversible tokens and coherent date-shifts preserve clinical utility while minimizing exposure. | Production deployments calling external LLM providers **must** still maintain a valid Data Processing Agreement (DPA) and appropriate transfer safeguards (e.g., SCCs). |
| **EU MDR (2017/745) — Non-Medical Device** | FHIR 4sure is **not** a Medical Device. It performs no diagnosis, triage, risk scoring, or clinical decision support. | Intended strictly as privacy-mediation infrastructure and Research Use Only (RUO) validation on 100% synthetic test data (`datasets/synthetic_cases.json`). |
| **EU AI Act** | FHIR 4sure is a deterministic privacy guardrail / middleware layer, not a high-risk clinical AI model. | Provenance manifests (`policy_version`, `lexicon_sha256`, `engine_version`) provide auditability for downstream AI governance. |
| **Terminology Licensing** | Uses open HL7 FHIR R4B schemas and a self-contained declarative FR/EN eponym lexicon. | No proprietary licensed terminologies (e.g., SNOMED CT code tables) are embedded. |

---

## 2. ISO 14971-Inspired Hazard & Traceability Matrix

| Hazard ID | Failure Mode | Harm Class | Architectural Mitigation (ADR) | Blocking Gate Metric & CI Enforcement |
| :--- | :--- | :--- | :--- | :--- |
| `H-01` | Direct PII (`Patient.name`, `NISS`, `NIR`, `NHS`, `SSN`, `phone`, `email`, `IBAN`, `Cusching` typo) survives into outbound payload | **Privacy** | 4-layer local cascade: structured anchors + bounded fuzzy + checksum-validated detectors + optional `SpacyNerDetector` ([ADR-0004](adr/0004-deterministic-first-cascade-and-pluggable-local-ner.md), [ADR-0005](adr/0005-span-selective-collision-resolution-and-provenance-audit.md)) | `pii_leak_rate == 0.0` (span-aware audit); checksum & fuzzy unit tests |
| `H-02` | PII leaks via hidden HL7 FHIR R4B vectors (`text.div` XHTML, `Reference.display`, `extension`, Base64 `DocumentReference` attachments) | **Privacy** | Recursive FHIR R4B walker + Base64 text decode/scrub/re-encode + fail-closed `BLOCK_UNSUPPORTED_BINARY` ([ADR-0002](adr/0002-fhir-r4b-compliance-and-hidden-vectors.md)) | `pii_leak_rate == 0.0`; `fhir_r4_validity_rate == 1.0`; adversarial XHTML/Base64/PDF tests |
| `H-03` | Clinical eponym (*Bristol*, *Fitzpatrick*, *Takotsubo*, *Cushing*, *Gilbert*, *Berger*, *Wilson*) over-redacted or misattributed during surname/city collision | **Clinical / Utility** | Versioned FR/EN lexicon + hospital overlay + 3-state span arbiter with selective preservation ([ADR-0004](adr/0004-deterministic-first-cascade-and-pluggable-local-ner.md), [ADR-0005](adr/0005-span-selective-collision-resolution-and-provenance-audit.md)) | `eponym_preservation_rate == 1.0`; `collision_resolution_accuracy == 1.0` |
| `H-04` | Reverse-inference PII leak (e.g., `syndrome de [PATIENT_1]` or reusing `[PATIENT_1]` for ambiguous spans) | **Privacy / Clinical** | Preserve clear eponym span untouched; fail-closed `BLOCK_CONFLICT` (HTTP `422`) by default or neutral `[REDACTED_AMBIGUOUS]` in `MASK_AMBIGUOUS` mode ([ADR-0005](adr/0005-span-selective-collision-resolution-and-provenance-audit.md)) | `pii_leak_rate == 0.0` (anti-reverse-inference invariant); `collision_resolution_accuracy == 1.0` |
| `H-05` | Clinical integrity corruption (date-shifting `TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `acuité 10/10`, `4/5`, or altering dosages/vitals/negations) | **Clinical Safety** | High-priority Clinical Integrity Protection Guard shielding ratios, scores, dosages, vitals, and negations ([ADR-0006](adr/0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)) | `clinical_integrity_rate == 1.0`; dedicated ratio/dosage/negation regression tests |
| `H-06` | Tampered/expired `sealed_context`, revoked AEAD key, or LLM-hallucinated placeholder (`[PATIENT_99]`) corrupts rehydration | **Privacy / Clinical** | AES-256-GCM AEAD with short TTL + `kid` multi-key rotation; fail-closed on tamper/expiry/revocation; ignore unknown placeholders safely ([ADR-0003](adr/0003-ephemeral-stateless-pseudonymization-and-aead.md)) | `roundtrip_rehydration_rate == 1.0`; adversarial crypto & hallucinated-placeholder tests |
| `H-07` | Secondary PII leakage in stdout/stderr logs, HTTP `422` conflict responses, stack traces, or Prometheus labels | **Privacy** | Strictly kind-only structured JSON logging; zero raw PII in HTTP `422` / exceptions / metrics; binary fail-closed rejection ([ADR-0002](adr/0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0006](adr/0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)) | Automated **Zero-PII-in-Logs** test suite across full synthetic dataset |
| `H-08` | Indirect re-identification via quasi-identifiers (`birthDate` > 89, `Practitioner`, `Organization`, `Location`) or persistent PII vault exposure | **Privacy** | `strict_safe_harbor` default profile (`90+` age cap, quasi-ID masking, coherent date-shift) + zero disk/DB/Redis storage ([ADR-0003](adr/0003-ephemeral-stateless-pseudonymization-and-aead.md), [ADR-0006](adr/0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)) | Policy enforcement tests for `strict_safe_harbor` & `90+` age cap |
| `H-09` | Structural HL7 FHIR R4B drift breaking downstream EHR or external model ingestion | **Clinical / Interop** | Strict validation against official `fhir.resources` (R4B) at ingress and egress ([ADR-0001](adr/0001-dual-architecture-privacy-focus.md), [ADR-0002](adr/0002-fhir-r4b-compliance-and-hidden-vectors.md)) | `fhir_r4_validity_rate == 1.0` |
| `H-10` | Silent regression or untraceable policy/lexicon drift across releases | **Governance** | Zero-PII Provenance Manifest (`policy_version`, `lexicon_sha256`, `engine_version`) + Policy-as-Code CI Release Gate ([ADR-0001](adr/0001-dual-architecture-privacy-focus.md), [ADR-0007](adr/0007-deterministic-eval-gate-and-risk-governance.md)) | `fhir4sure gate` (`PASS` exit `0` / `BLOCK_DEPLOY` exit `2`) in GitHub Actions |

---

## 3. Residual Risks Register

1. **Deterministic Mode Without `.[ner]` (`H-01`)**: When `SpacyNerDetector` is not enabled (`NullNerDetector` in lightweight/CI mode), unstructured third-party names absent from structured metadata and lacking honorifics (e.g., *"vu avec Kevin hier"*) are not detected by deterministic rules alone. Production deployments ingesting unanchored free prose **must** enable `.[ner]` or enforce complete metadata anchoring.
2. **Rare-Disease Singling-Out (`H-08`)**: Combining multiple rare conditions in free clinical prose (e.g., *Takotsubo* + *Cushing* + exact clinical trajectory) remains theoretically singulable; `strict_safe_harbor` minimizes indirect identifiers but does not provide mathematical *k*-anonymity over free text.
3. **Caller-Side `sealed_context` Hygiene (`H-06`)**: In 2-step stateless mode (`/v1/pseudonymize` → `/v1/rehydrate`), the internal caller holds the AEAD `sealed_context` and **must never** forward it to the external model or log it.
4. **Finite Synthetic Dataset Coverage (`H-10`)**: A curated 30-case dataset cannot exhaustively anticipate every hospital shorthand variation; every production edge case must be added as a permanent regression case in `datasets/synthetic_cases.json`, and `datasets/adversarial_benchmark.json` tracks unanchored free-prose recall.
5. **Perimeter & Legal Prerequisites**: This repository is a **Reference Architecture & RUO Privacy Proxy**; production deployment requires an upstream API Gateway (AuthN/AuthZ, rate limiting), HDS/compliant hosting, a DPA/SCC with external model providers, and a DPIA/AIPD under GDPR Art. 4(5) & Art. 9.
