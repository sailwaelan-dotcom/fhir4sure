# ADR-0006: `strict_safe_harbor`, Clinical Integrity Guard & Kind-Only Ops

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail Chafai
- **Amended by**: [ADR-0008](0008-eu-gdpr-minimization-and-pseudonymization-domain.md) (`eu_gdpr_minimization` default profile & `birthDate` handling)
- **Related ADRs**: [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0003](0003-ephemeral-stateless-pseudonymization-and-aead.md), [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md)
- **Governance Hazard IDs**: `H-05`, `H-07`, `H-08`

## Context and Problem Statement

Two symmetric failure modes threaten clinical privacy proxies in production:
1. **Indirect re-identification & secondary log leaks**: Exposing exact `birthDate` (especially ages > 89), practitioner/hospital/city quasi-identifiers, or echoing raw PII inside exception tracebacks, HTTP `422` error bodies, or application logs.
2. **Silent clinical corruption under redaction**: Over-eager date or numeric PII detectors misinterpreting clinical ratios (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `acuité 10/10`, `testing musculaire 4/5`) as `DD/MM` dates and date-shifting them (e.g., `Apgar 9/10` → `Apgar 16/11`), or corrupting dosages (`Lévothyroxine 75 mcg`, `0.5 mg/kg`), vitals (`SpO2 88%`), and negation markers (*"pas d'allergie connue"*, *"denies chest pain"*).

## Decision Drivers

1. **Quasi-identifier hardening**: Default to Safe Harbor-aligned protection while allowing controlled policy tuning for non-direct quasi-identifiers.
2. **Patient safety (`clinical_integrity_rate`)**: Never corrupt clinical ratios, scores, dosages, vitals, or negations.
3. **Zero-PII observability**: Logs, error responses, and metrics must be safe for centralized log aggregation.
4. **Containerized production readiness**: Clean health probes, Prometheus metrics, and non-root runtime image.

## Decision Outcome

1. **Two-Tier Policy-as-Code (`strict_safe_harbor` Default)**:
   - **Default (`strict_safe_harbor`)**: Masks direct identifiers + `Practitioner` + `Organization` + `Location`; replaces `Patient.birthDate` with age capped at `90+` (HIPAA Safe Harbor aligned); coherently date-shifts clinical dates.
   - **Non-relaxable core**: Direct identifiers, hidden FHIR vectors ([ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md)), and kind-only logging cannot be disabled by policy.
   - **Policy-adjustable tier**: Only quasi-identifiers (`Practitioner`, `Organization`, `Location` granularity) may be adjusted via versioned policy profiles.
2. **Clinical Integrity Protection Guard**:
   - High-priority protected clinical span rules execute before/alongside numeric and date detectors to shield:
     - Clinical ratios and scores (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `acuité 10/10`, `testing 4/5`, `Bristol 1–7`, `Fitzpatrick I–VI`),
     - Dosages and units (`75 mcg`, `1000 mg`, `0.5 mg/kg`, `UI/j`),
     - Vitals and labs (`SpO2 88%`, `FC`, `FR`, `HbA1c`),
     - Clinical negation phrases (*"pas d'allergie connue"*, *"denies chest pain"*).
3. **Kind-Only Observability & Production Packaging**:
   - Structured JSON logging emits **only** token kinds, counts, policy/lexicon metadata, and error codes — **zero raw PII** across stdout/stderr, HTTP `422` bodies, and unhandled exception handlers.
   - Expose `/healthz`, `/readyz`, and `/metrics` (Prometheus counters/histograms with **no** high-cardinality or PII labels).
   - Ship a multi-stage, **non-root `Dockerfile`**.

## Considered Options

### Option 1: `strict_safe_harbor` + Clinical Integrity Guard + Kind-Only Ops (Chosen)
- **Pros**: Balances indirect re-identification defense, patient-safety preservation, and safe production observability.
- **Cons**: Requires maintaining protected clinical ratio/dosage patterns alongside date/ID detectors.

### Option 2: Direct Identifiers Only (Leave Practitioners, Hospitals, Cities, Exact Birth Dates)
- **Rejected**: High indirect re-identification risk when rare clinical profiles combine with hospital + city + exact DOB.

### Option 3: Standard Unfiltered Framework Logging
- **Rejected**: Primary cause of secondary PII leaks in production CI/CD and log aggregators.

## Consequences

### Positive
- Prevents the classic *"Apgar 9/10 date-shifted to 16/11"* clinical safety bug.
- Logs and HTTP `422` conflict responses can be safely inspected by ops teams without exposing PHI/PII.

### Negative & Trade-offs
- Strict quasi-identifier masking may obscure hospital-type context unless explicitly tuned via a versioned quasi-identifier policy.

### Residual Risks
- Rare-disease singling-out (combining multiple rare conditions in free prose) cannot be mathematically eliminated into formal *k*-anonymity without destroying clinical utility (`H-05`, `H-07`, `H-08`).

## Verification & CI Enforcement

- Gate metric `clinical_integrity_rate == 1.0` with explicit tests on `TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `Lévothyroxine 75 mcg`, `SpO2 88%`, and negation phrases.
- Automated **Zero-PII-in-Logs** test capturing structured logs and HTTP `422` payloads across the entire synthetic dataset and asserting zero raw PII values appear.
