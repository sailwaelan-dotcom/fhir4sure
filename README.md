# FHIR 4sure

**HL7 FHIR R4B Pseudonymization & Eponym-Safe Privacy Proxy with Policy-as-Code CI/CD Release Gate (FR / EN)**

> **Research Use Only (RUO) — Non-MDR.**
> FHIR 4sure performs **ephemeral pseudonymization under GDPR Art. 4(5)** (not irreversible anonymization) on **100% synthetic** bilingual French/Belgian and English clinical data (`Jean Cushing`, `Jean Gilbert`, `Claire Berger`, synthetic NISS `89.04.12-000.99`, dummy phone numbers). It is **not** a Medical Device under EU MDR, does **not** process real Protected Health Information (PHI), and must **not** be used for clinical decision-making.

---

## Why FHIR 4sure?

When healthcare systems forward clinical notes or HL7 FHIR payloads to external language models, standard anonymizers fail in three dangerous ways:
1. **Eponym over-redaction**: Generic NERs strip critical clinical terms like *Bristol* (stool scale), *Fitzpatrick* (phototype), *Takotsubo* / *Takutsubo*, *Cushing*, *Glasgow*, *Gilbert*, or *Parkinson* because they look like surnames or cities.
2. **Surname / city collisions & reverse-inference leaks**: If a patient is actually named *Jean Cushing* and has *Cushing's syndrome* (or lives in *Bristol* with *Bristol scale 6*), naive masking either leaks the patient's name or emits `"syndrome de [PATIENT_1]"` — allowing an external LLM to infer the patient's surname immediately.
3. **Hidden FHIR vectors & clinical corruption**: PII leaks through `Resource.text.div` (XHTML), `Reference.display`, or Base64 `DocumentReference` attachments, while over-eager date detectors corrupt clinical ratios (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`).

**FHIR 4sure** solves this with a stateless, production-ready **HL7 FHIR R4B proxy** (Python SDK + FastAPI) paired with a **6-metric Policy-as-Code CI/CD Release Gate**.

---

## Architecture

```mermaid
flowchart TD
    IN["Internal Input (HL7 FHIR R4B or Raw Text + Metadata)"] --> VAL["fhir.resources R4B Validation / Encapsulation + Binary Fail-Closed"]
    VAL --> DET["Local 4-Layer Cascade: Anchors + Checksums (NISS/NIR/NHS/SSN) + FR/EN Eponym Lexicon + Optional Local NER"]
    DET --> ARB["3-State Span Conflict Arbiter (PII / CLINICAL_EPONYM / AMBIGUOUS)"]
    ARB -->|"Clear PII"| PSEUDO["Typed Tokens + Coherent Date-Shift + strict_safe_harbor"]
    ARB -->|"Clear Eponym"| KEEP["Span-Selective Preservation (e.g. syndrome de Cushing)"]
    ARB -->|"Ambiguous Collision"| POL["Fail-Closed HTTP 422 BLOCK_CONFLICT (or opt-in [REDACTED_AMBIGUOUS])"]
    PSEUDO --> OUT["Validated HL7 FHIR R4B Output + Zero-PII Manifest + AEAD sealed_context / Forward"]
    KEEP --> OUT
```

---

## Repository Status

- **Architecture & Governance Locked — Implementation Ready**:
  - Complete ADR suite: [`docs/adr/README.md`](docs/adr/README.md) (`ADR-0001` through `ADR-0007`)
  - Risk & Governance Matrix (ISO 14971-inspired): [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md)
  - Implementation & Correction Prompt: [`docs/IMPLEMENTATION_PROMPT.md`](docs/IMPLEMENTATION_PROMPT.md)
- **Next milestone**: Implement the runtime proxy (`fhir_processor`, 4-layer detectors, conflict arbiter, AEAD crypto, FastAPI microservice, kind-only ops) and the 6-metric deterministic eval gate + adversarial synthetic dataset.

---

## Documentation

- [Architecture Decision Records (`docs/adr/README.md`)](docs/adr/README.md)
- [Risk & Governance Matrix (`docs/GOVERNANCE.md`)](docs/GOVERNANCE.md)
- [Implementation & Correction Prompt (`docs/IMPLEMENTATION_PROMPT.md`)](docs/IMPLEMENTATION_PROMPT.md)
- [MIT License](LICENSE)
