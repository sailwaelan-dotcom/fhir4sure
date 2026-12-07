# FHIR 4sure

[![CI](https://github.com/sailwaelan-dotcom/fhir4sure/actions/workflows/ci.yml/badge.svg)](https://github.com/sailwaelan-dotcom/fhir4sure/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![HL7 FHIR R4B](https://img.shields.io/badge/HL7%20FHIR-R4B-E34F26)
![GDPR Art. 4(5) · Non-MDR RUO](https://img.shields.io/badge/scope-RUO%20%C2%B7%20Non--MDR-4c566a)
![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Cloud_Run_EU_(Belgium)-166534?style=flat&logo=googlecloud&logoColor=white)](https://fhir4sure-demo-rabois5lva-ew.a.run.app)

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

### Live Interactive Playground (Google Cloud Run · Belgium)

Try all 4 adversarial scenarios (eponym collision, fail-closed `422 BLOCK_CONFLICT`, EU GDPR age 90+ minimization, and HL7 FHIR R4B XHTML bundle scrubbing + AES-256-GCM roundtrip rehydration) directly in your browser — **100% synthetic data only, hosted in `europe-west1` (Belgium)**:

**[Launch Live Playground](https://fhir4sure-demo-rabois5lva-ew.a.run.app)** · **[OpenAPI Swagger `/docs`](https://fhir4sure-demo-rabois5lva-ew.a.run.app/docs)**

![FHIR 4sure Live Playground](docs/assets/demo_playground.png)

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

## Scope, Boundaries & Reusable Value

FHIR 4sure (`v0.3.0`, MIT · RUO) is a **frozen Reference Architecture & Policy-as-Code Evaluation Harness**, not a drop-in hospital production product.

### What This Repository Does — and Does Not — Replace
- **Not a turnkey hospital appliance**: Assumes structured HL7 FHIR R4B or UTF-8 clinical text. It provides no HL7v2/MLLP or PDF/OCR ingestion pipeline, no hospital-corpus NER benchmark comparable to domain-trained pipelines (e.g., AP-HP `EDS-NLP`), and no commercial DPA, SLA, or contractual liability transfer.
- **What the `30/30` CI Release Gate proves (and does not prove)**: Proves deterministic non-regression on adversarial eponym collisions, anti-reverse-inference (`[PATIENT_1]` is never reused on ambiguous spans), clinical integrity guards (`TA 12/8`, `Apgar 9/10`, `1900 kcal/j`), hidden FHIR R4B vectors, and AEAD roundtrips under `NullNerDetector`. It does **not** prove clinical recall/precision on noisy real hospital discharge summaries (production free prose requires `.[ner]` benchmarked on an annotated local corpus), nor does it eliminate theoretical rare-disease singling-out across combined clinical trajectories (see [Residual Risks Register](docs/GOVERNANCE.md#3-residual-risks-register)).
- **No legal shortcut under GDPR Art. 4(5) & Art. 9**: Reversible pseudonymization remains special-category health data while decryption keys exist. It is a data-minimization and defense-in-depth control, **not** an exemption from an upstream API Gateway (AuthN/AuthZ, mTLS, rate limiting, egress controls), HDS/compliant hosting, an Art. 28 DPA / SCC (or BAA), an Art. 35 DPIA/AIPD, or sovereign/zero-retention LLM residency.

### Where the Reusable Engineering Value Lives
Rather than deploying this FastAPI service standalone in front of an EHR, the patterns built to be lifted into real HealthTech stacks are:
1. **3-state span collision arbiter** (`PII` / `CLINICAL_EPONYM` / `AMBIGUOUS`) with fail-closed anti-reverse-inference (`src/fhir4sure/resolver.py`).
2. **Stateless AES-256-GCM AEAD `sealed_context` + keyed date-shift** (`src/fhir4sure/crypto.py`) avoiding persistent PII token vaults.
3. **Clinical-integrity & FHIR R4B hidden-vector Policy-as-Code harness** (`src/fhir4sure/eval/`, `datasets/synthetic_cases.json`), reusable as a deterministic defense-in-depth layer alongside corpus-trained NER (`EDS-NLP`, `Presidio`, cloud DLP) or sovereign zero-retention LLM endpoints.

---

## Documentation

- [Technical Specification (`docs/SPEC.md`)](docs/SPEC.md)
- [Architecture Decision Records (`docs/adr/README.md`)](docs/adr/README.md)
- [Risk & Governance Matrix (`docs/GOVERNANCE.md`)](docs/GOVERNANCE.md)
- [MIT License](LICENSE)
