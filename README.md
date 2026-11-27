# FHIR 4sure

[![CI](https://github.com/sailwaelan-dotcom/fhir4sure/actions/workflows/ci.yml/badge.svg)](https://github.com/sailwaelan-dotcom/fhir4sure/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![HL7 FHIR R4B](https://img.shields.io/badge/HL7%20FHIR-R4B-E34F26)
![GDPR Art. 4(5) · Non-MDR RUO](https://img.shields.io/badge/scope-RUO%20%C2%B7%20Non--MDR-4c566a)
![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)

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

### Before / After (Verified Runtime Behavior)

| Scenario | Input | Output | Invariant Enforced |
| :--- | :--- | :--- | :--- |
| **Clear collision** (Patient *Jean Cushing*) | `M. Cushing présente un syndrome de Cushing. TA 12/8.` | `M. [PATIENT_1] présente un syndrome de Cushing. TA 12/8.` | Surname masked, clinical eponym & BP ratio preserved |
| **Ambiguous collision** (Patient *Jean Cushing*) | `Cushing stable à 3 mois.` | HTTP `422 BLOCK_CONFLICT` (or `[REDACTED_AMBIGUOUS] stable à 3 mois.` under `MASK_AMBIGUOUS`) | Never reuses `[PATIENT_1]` → prevents reverse inference |
| **EU GDPR minimization & clinical integrity** | `Patient né le 04/05/1930, âgé de 96 ans. Apport 1900 kcal/j.` | `Patient [AGE_90_PLUS], [AGE_90_PLUS]. Apport 1900 kcal/j.` (`Patient.birthDate` omitted & restored losslessly) | Explicit `[AGE_*]` brackets + lossless FHIR `birthDate`; never corrupts `1900 kcal/j` |

---

## Architecture

```mermaid
flowchart TD
    IN["Internal Input (HL7 FHIR R4B or Raw Text + Metadata)"] --> VAL["fhir.resources R4B Validation / Encapsulation + Binary Fail-Closed"]
    VAL --> DET["Local 4-Layer Cascade: Anchors + EU-First Checksums (NISS/INAMI/NIR/RPPS/FINESS) + FR/EN Eponym Lexicon + Optional Local NER"]
    DET --> ARB["3-State Span Conflict Arbiter (PII / CLINICAL_EPONYM / AMBIGUOUS)"]
    ARB -->|"Clear PII"| PSEUDO["Typed Tokens + Coherent Date-Shift + eu_gdpr_minimization"]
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
  - 182 automated tests, including zero-PII-in-logs, crypto adversarial, FHIR hidden-vector, and gate degradation tests.
- **Documentation**:
  - Complete ADR suite: [`docs/adr/README.md`](docs/adr/README.md) (`ADR-0001` through `ADR-0008`)
  - Technical specification: [`docs/SPEC.md`](docs/SPEC.md)
  - Risk & Governance Matrix (ISO 14971-inspired): [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md)

### Engineering Proof Points

| Capability | Implementation | Reference |
| :--- | :--- | :--- |
| **3-state span arbiter & anti-reverse-inference** | `PII` / `CLINICAL_EPONYM` / `AMBIGUOUS` arbitration (`src/fhir4sure/resolver.py`, `src/fhir4sure/detectors/eponyms.py`) | [ADR-0005](docs/adr/0005-span-selective-collision-resolution-and-provenance-audit.md) |
| **Stateless AES-256-GCM AEAD & date-shifting** | Zero DB/Redis, short TTL, `kid` rotation/revocation, keyed HMAC-SHA256 delta, language-consistent DMY/MDY (`src/fhir4sure/crypto.py`) | [ADR-0003](docs/adr/0003-ephemeral-stateless-pseudonymization-and-aead.md) |
| **HL7 FHIR R4B hidden-vector scrubbing** | `fhir.resources` R4B ingress/egress validation, XHTML `text.div`, `Reference.display`, `fullUrl`, `RelatedPerson`/`Patient.contact`, Base64 text decode/scrub/re-encode, fail-closed binary & external `Attachment.url`, lossless `HumanName`/`Address` roundtrip (`src/fhir4sure/fhir_processor.py`) | [ADR-0002](docs/adr/0002-fhir-r4b-compliance-and-hidden-vectors.md) |
| **EU GDPR minimization & age brackets** | Default `eu_gdpr_minimization` profile + `purpose` manifest tracking (`ADR-0008`), lossless `Patient.birthDate` omission/restoration, `[AGE_*]` brackets, plus `strict_safe_harbor` compatibility (`src/fhir4sure/policy.py`, `src/fhir4sure/fhir_processor.py`) | [ADR-0008](docs/adr/0008-eu-gdpr-minimization-and-pseudonymization-domain.md) |
| **Multi-jurisdiction checksums & Clinical Integrity Guard** | EU-first BE `NISS`/`INAMI`, FR `NIR`/`RPPS`/`FINESS`, SEPA `IBAN`, plus secondary UK `NHS` / US `SSN`, BE/FR/US phones; shields ratios, dosages, vitals, negations (`src/fhir4sure/detectors/structured.py`) | [ADR-0004](docs/adr/0004-deterministic-first-cascade-and-pluggable-local-ner.md) · [ADR-0006](docs/adr/0006-safe-harbor-clinical-integrity-and-kind-only-ops.md) · [ADR-0008](docs/adr/0008-eu-gdpr-minimization-and-pseudonymization-domain.md) |
| **Zero-PII kind-only ops & defensive HTTP surface** | Allowlisted JSON logger verified by Zero-PII-in-Logs tests, fail-closed `KeyRing` + `/readyz` 503 outside dev, streaming chunked `413` body limit, sync threadpool handlers, non-root multi-stage container (`src/fhir4sure/logging_utils.py`, `src/fhir4sure/api.py`, `Dockerfile`) | [ADR-0006](docs/adr/0006-safe-harbor-clinical-integrity-and-kind-only-ops.md) |
| **Policy-as-Code CI Release Gate & ISO 14971 governance** | 6 blocking metrics, span-aware leak audit, nominal `PASS` (exit `0`) & degraded `BLOCK_DEPLOY` (exit `2`) gated in CI, explicit residual-risk register (`src/fhir4sure/eval/`, `docs/GOVERNANCE.md`, `.github/workflows/ci.yml`) | [ADR-0007](docs/adr/0007-deterministic-eval-gate-and-risk-governance.md) |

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
docker build -t fhir4sure:0.3.0 .
docker run --rm -p 8000:8000 -e FHIR4SURE_ENV=dev fhir4sure:0.3.0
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
- [MIT License](LICENSE)
