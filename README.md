# FHIR 4sure

**HL7 FHIR R4B Pseudonymization & Eponym-Safe Privacy Proxy with Policy-as-Code CI/CD Release Gate (FR / EN)**

> **Research Use Only (RUO) — Non-MDR.**
> FHIR 4sure performs **ephemeral pseudonymization under GDPR Art. 4(5)** (not irreversible anonymization) on **100% synthetic** bilingual French/Belgian and English clinical data (`Jean Cushing`, `Jean Gilbert`, `Claire Berger`, synthetic NISS `85.03.12-000.88`, dummy phone numbers). It is **not** a Medical Device under EU MDR, does **not** process real Protected Health Information (PHI), and must **not** be used for clinical decision-making.

---

## Why FHIR 4sure?

When healthcare systems forward clinical notes or HL7 FHIR payloads to external language models, standard anonymizers fail in three dangerous ways:
1. **Eponym over-redaction**: Generic NERs strip critical clinical terms like *Bristol* (stool scale), *Fitzpatrick* (phototype), *Takotsubo* / *Takutsubo*, *Cushing*, *Glasgow*, *Gilbert*, or *Parkinson* because they look like surnames or cities.
2. **Surname / city collisions & reverse-inference leaks**: If a patient is actually named *Jean Cushing* and has *Cushing's syndrome* (or lives in *Bristol* with *Bristol scale 6*), naive masking either leaks the patient's name or emits `"syndrome de [PATIENT_1]"` — allowing an external LLM to infer the patient's surname immediately.
3. **Hidden FHIR vectors & clinical corruption**: PII leaks through `Resource.text.div` (XHTML), `Reference.display`, or Base64 `DocumentReference` attachments, while over-eager date detectors corrupt clinical ratios (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`).

**FHIR 4sure** solves this with a stateless **Reference Architecture & RUO HL7 FHIR R4B Privacy Proxy** (Python SDK + FastAPI) paired with a **6-metric Policy-as-Code CI/CD Release Gate**.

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

- **Implemented and gate-verified**:
  - Runtime proxy: `policy`, 4-layer detectors, 3-state resolver, AEAD crypto, HL7 FHIR R4B processor, Python SDK, FastAPI API, kind-only ops.
  - Deterministic evaluation: span-aware PII audit, six blocking metrics, `PASS` / `BLOCK_DEPLOY` release gate.
  - Bilingual synthetic dataset: 30 adversarial FR/BE + EN cases.
  - 140+ automated tests, including zero-PII-in-logs, crypto adversarial, FHIR hidden-vector, and gate degradation tests.
- **Documentation**:
  - Complete ADR suite: [`docs/adr/README.md`](docs/adr/README.md) (`ADR-0001` through `ADR-0007`)
  - Technical specification: [`docs/SPEC.md`](docs/SPEC.md)
  - Risk & Governance Matrix (ISO 14971-inspired): [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md)

---

## Quickstart

```bash
python -m pip install -e ".[dev]"

# Deterministic release gate (PASS, exit 0)
fhir4sure gate --dataset datasets/synthetic_cases.json --json

# Pseudonymize raw text with patient metadata (ephemeral local demo without sealing)
fhir4sure pseudonymize \
  --text "M. Cushing présente un syndrome de Cushing. TA 12/8." \
  --metadata metadata.json --no-seal --json

# Run the FastAPI microservice (dev mode; use FHIR4SURE_AEAD_KEYS outside dev)
FHIR4SURE_ENV=dev fhir4sure serve --host 0.0.0.0 --port 8000
```

`metadata.json`:

```json
{
  "patient": {
    "resourceType": "Patient",
    "name": [{"given": ["Jean"], "family": "Cushing"}]
  }
}
```

Production AEAD keys:

```bash
export FHIR4SURE_AEAD_KEYS='{"2026-11":"<base64-32-byte-key>","2026-12":"<base64-32-byte-key>"}'
export FHIR4SURE_AEAD_ACTIVE_KID="2026-12"
export FHIR4SURE_AEAD_REVOKED_KIDS="2026-10"
```

Build the non-root container:

```bash
docker build -t fhir4sure:0.2.0 .
docker run --rm -p 8000:8000 -e FHIR4SURE_ENV=dev fhir4sure:0.2.0
# Outside dev, pass -e FHIR4SURE_AEAD_KEYS='{"2026-11":"<base64-32-byte-key>"}'
```

---

## Verification

```bash
ruff check src tests
ruff format --check src tests
pytest -v
fhir4sure gate --dataset datasets/synthetic_cases.json --json   # PASS, exit 0
fhir4sure gate --dataset datasets/degraded_gate_smoke.json --json # BLOCK_DEPLOY, exit 2
```

---

## Scope Boundaries & Deployment Prerequisites

FHIR 4sure is a **Reference Architecture & RUO Privacy Proxy**. Before any real-world clinical deployment, integrators must provide:
- **Perimeter Security**: an upstream API Gateway handling AuthN/AuthZ (mTLS/OAuth2), rate limiting, and network egress controls.
- **Regulatory & Legal Compliance**: under **GDPR Art. 4(5) & Art. 9**, reversible pseudonymization remains personal health data while keys exist; HDS/compliant hosting, a DPA/SCC (or BAA) with any external model provider, and a DPIA/AIPD are mandatory.
- **Clinical Corpus Validation**: enable the Python SDK extra `.[ner]` (`FHIR4SURE_NER_BACKEND=spacy`) and benchmark on a representative, annotated local hospital corpus before clinical rollout (`NullNerDetector` only covers deterministic rules, checksums, and anchored metadata).

---

## Documentation

- [Technical Specification (`docs/SPEC.md`)](docs/SPEC.md)
- [Architecture Decision Records (`docs/adr/README.md`)](docs/adr/README.md)
- [Risk & Governance Matrix (`docs/GOVERNANCE.md`)](docs/GOVERNANCE.md)
- [Implementation & Correction Prompt (`docs/IMPLEMENTATION_PROMPT.md`)](docs/IMPLEMENTATION_PROMPT.md)
- [MIT License](LICENSE)
