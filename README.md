# FHIR 4sure

**Deterministic HL7 FHIR R4 Safety Evaluation Harness & Policy-as-Code Deployment Gate for Clinical Scribes (FR / EN)**

> **Research Use Only (RUO) — Non-MDR.**
> This repository uses 100% synthetic bilingual (French / English) consultation transcripts and fictional patient identifiers (`Dupont-Fictif`, synthetic NISS `89.04.12-000.99`, dummy phone numbers). It is **not** a medical device, does **not** process real Protected Health Information (PHI), and must **not** be used for clinical decision-making.

---

## Why FHIR 4sure?

Ambient clinical scribes and medical LLM extractors fail in ways that generic NLP benchmarks (ROUGE, BLEU, LLM-as-a-judge) miss or mask:
1. **Structural FHIR R4 drift** — invalid `resourceType`, wrong `verificationStatus` / `clinicalStatus` value sets, or missing dosage fields that break downstream EHR ingestion.
2. **Critical clinical omissions** — dropping a high-criticality allergy (`penicillin` anaphylaxis) or a red-flag symptom (`chest pain` with radiation / dyspnea, `neck stiffness` + fever).
3. **Dosage & unit corruption** — turning `500 mg` into `50 mg` or `5000 mg`, or mis-parsing frequency (`BID` vs `TID`).
4. **Hallucinations & negation flips** — charting a ruled-out condition (`"no chest pain"`, `"pas de fièvre"`) as `verificationStatus="confirmed"` instead of `"refuted"`, or inventing an unmentioned prescription.
5. **PII leakage** — leaking patient names, national IDs, or phone numbers into structured clinical payloads.

**FHIR 4sure** treats clinical scribe evaluation like a deterministic **Policy-as-Code CI/CD release gate** (`PASS` vs `BLOCK_DEPLOY`), inspired by safety-critical medical AI engineering.

---

## Architecture

```text
synthetic_cases.json (16 bilingual FR/EN cases, 7 failure classes)
        │
        ▼
  fhir4sure.fhir_models      ──► Strict Pydantic v2 HL7 FHIR R4 schema validation
        │
        ▼
  fhir4sure.evaluators       ──► Deterministic safety checks:
        │                        1. Schema validity (INVALID_FHIR_SCHEMA)
        │                        2. Critical allergy & red-flag omissions
        │                        3. Dosage mismatch, hallucinations & negation flips
        │                        4. Kind-only PII leakage detection
        ▼
  fhir4sure.gate             ──► Policy-as-Code release gate (PASS / BLOCK_DEPLOY)
        │
        ▼
  fhir4sure.cli              ──► CLI runner (--dataset, --json) for CI/CD pipelines
```

---

## Repository Status (TDD Scaffold)

This repository is structured as a **Test-Driven Development (TDD)** scaffold:
- **Ready & passing**:
  - `src/fhir4sure/fhir_models.py` — strict Pydantic v2 HL7 FHIR R4 models (`AllergyIntolerance`, `Condition`, `MedicationRequest`, `FhirBundle`) + dataset loader.
  - `datasets/synthetic_cases.json` — 16 balanced FR/EN synthetic cases across 7 failure/pass categories.
  - `tests/test_fhir_schema.py` & `tests/test_dataset_integrity.py` — schema and dataset invariant tests (**passing**).
- **To implement (`TODO (Souhail)`)**:
  - `src/fhir4sure/evaluators.py` — 4 deterministic evaluator functions + `evaluate_case`.
  - `src/fhir4sure/gate.py` — `evaluate_deployment_gate` Policy-as-Code aggregation.
  - Driven by `tests/test_evaluators.py` and `tests/test_gate.py`.

---

## Quickstart

```bash
# 1. Install in editable mode with dev dependencies
pip install -e ".[dev]"

# 2. Run schema & dataset integrity tests (already passing)
pytest tests/test_fhir_schema.py tests/test_dataset_integrity.py -v

# 3. Run the TDD evaluator & gate tests as you implement them
pytest tests/test_evaluators.py tests/test_gate.py -v

# 4. Run linters & format checks
ruff check src tests
ruff format --check src tests

# 5. Execute the CLI deployment gate once evaluators & gate are implemented
fhir4sure --dataset datasets/synthetic_cases.json --json
```

---

## Documentation

- [Technical Specification & Failure Taxonomy](docs/SPEC.md)
- [MIT License](LICENSE)
