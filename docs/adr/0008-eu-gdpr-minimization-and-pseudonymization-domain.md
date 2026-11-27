# ADR-0008: EU GDPR Data Minimization Profile (`eu_gdpr_minimization`) & EDPB 01/2025 Pseudonymization Domain

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail Chafai
- **Amends**: [ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md) (default policy profile & `birthDate` handling), [ADR-0003](0003-ephemeral-stateless-pseudonymization-and-aead.md) (pseudonymization domain invariants), [ADR-0004](0004-deterministic-first-cascade-and-pluggable-local-ner.md) (EU health identifier priority)
- **Related ADRs**: [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md)
- **Governance Hazard IDs**: `H-01`, `H-05`, `H-06`, `H-08`, `H-10`

## Context and Problem Statement

[ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md) locked `strict_safe_harbor` (aligned with US HIPAA Safe Harbor `45 CFR §164.514(b)`) as the default profile, aggregating ages above 89 into the sentinel `1900` / `1900-01-01`.

For European healthcare environments (Belgium, France, EU), that US-centric default creates two structural mismatches:
1. **Legal mismatch**: Under **GDPR Art. 4(5), Art. 5(1)(b)–(c), Art. 9, Art. 25, Art. 32, Art. 35**, **WP29 Opinion 05/2014**, and **EDPB Guidelines 01/2025 on Pseudonymisation**, compliance is risk-based across three axes — **singling-out**, **linkability**, and **inference** — rather than a fixed US checklist of 18 identifiers. Reversible pseudonymization remains **Article 9 special-category health data** as long as rehydration keys exist.
2. **Clinical & roundtrip mismatch**: Sending `Patient né en 1900` / `1900-01-01` to a downstream LLM presents a synthetic 126-year-old patient without communicating the Safe Harbor convention, and forced irreversible literal substitution to avoid corrupting clinical numbers such as `1900 kcal/j` during `rehydrate()`.

## Decision Drivers

1. **Data minimization by design (GDPR Art. 5(1)(c), Art. 25)**: Transmit only what is strictly needed for the declared clinical purpose; omit optional FHIR birth dates rather than fabricating `1900-01-01`.
2. **Clinical utility without numeric collisions**: Replace birth dates and explicit >89 ages in free prose with explicit clinical age-bracket tokens (`[AGE_90_PLUS]`, `[AGE_40_49]`, pediatric bands) rather than `1900`.
3. **Purpose limitation & accountability (Art. 5(1)(b), Art. 5(2), Art. 30)**: Bind every request to a declared `purpose` traced in the zero-PII provenance manifest.
4. **EDPB 01/2025 pseudonymization domain boundaries**: Enforce technical unlinkability between requests and document non-bypassable organizational/legal controls.
5. **EU-first health identifier coverage**: Prioritize Belgian and French statutory health identifiers (`NISS`, `INAMI`, `NIR`/`INS`, `RPPS`, `FINESS`, SEPA `IBAN`) ahead of secondary UK/US detectors (`NHS`, `SSN`).

## Decision Outcome

1. **Default EU Profile (`eu_gdpr_minimization`) with Secondary US Compatibility (`strict_safe_harbor`)**:
   - `DEFAULT_POLICY` switches to `profile = "eu_gdpr_minimization"` (`policy_id = "fhir4sure.eu_gdpr_minimization"`).
   - `strict_safe_harbor` remains available as an explicit named profile (`SAFE_HARBOR_POLICY` / `--profile strict_safe_harbor` / `"profile": "strict_safe_harbor"`) for US/HIPAA interoperability.
   - The non-relaxable core (direct identifiers, hidden FHIR vector scrubbing, clinical integrity guard, kind-only logging) remains identical across both profiles.

2. **Lossless `birthDate` Omission & Clinical Age Brackets**:
   - **Structured HL7 FHIR R4B (`Patient.birthDate`, `RelatedPerson.birthDate`, `Practitioner.birthDate`)**: Under `eu_gdpr_minimization`, `birthDate` (`0..1` optional in R4B) is **omitted** from any masked `Patient`, `RelatedPerson`, or `Practitioner` resource sent to external models and **restored losslessly** on `rehydrate()` via AEAD-sealed `structured_restorations`.
   - **Free prose**: Numeric and textual birth dates (`né le 04/05/1930`, `né le 12 mars 1930`, `born March 12, 1930`, `né en 1930`, `DOB: 1985-03-12`) and explicit patient ages above `max_exposed_age` (`âgé de 96 ans`, `94-year-old`, guarded against family-history clauses like `grand-mère décédée à 94 ans`) are generalized into coarse clinical age-bracket tokens:
     - Pediatric bands: `[AGE_0_1]`, `[AGE_2_5]`, `[AGE_6_11]`, `[AGE_12_17]`
     - Adult decades: `[AGE_18_29]`, `[AGE_30_39]`, `[AGE_40_49]`, `[AGE_50_59]`, `[AGE_60_69]`, `[AGE_70_79]`, `[AGE_80_89]`
     - Elderly cap: `[AGE_90_PLUS]`
   - Age-bracket substitutions are never added to `date_shifts`, guaranteeing zero collision with clinical measurements (`1900 kcal/j`).

3. **Declared `purpose` in Policy & Zero-PII Manifest (Art. 5(1)(b)/(c), Art. 30, Art. 89)**:
   - `PrivacyPolicy.purpose` accepts `clinical_summarization` (default), `clinical_coding`, or `research_ruo`.
   - `research_ruo` enforces non-relaxable masking of all quasi-identifiers (`mask_practitioner=True`, `mask_organization=True`, `mask_location=True`) at both policy validation and API request validation (`HTTP 422`).
   - **Monotonic server floor**: API callers can never downgrade a server configured with `purpose = "research_ruo"` to a weaker purpose or disable quasi-ID masking (rejected with `HTTP 422`). In `v0.3.0`, the universal core flag is named `enforce_core_invariants: Literal[True] = True`.
   - Every runtime manifest and release-gate report emits `"purpose"` alongside `"policy_id"` and `"policy_version"` with zero PII.

4. **EDPB 01/2025 Pseudonymization Domain Invariants**:
   - **Inter-request unlinkability**: Every request generates a fresh ephemeral mapping, fresh `[KIND_N]` counters starting at `1`, and a keyed per-request HMAC `delta_days`; `request_id` is never derived from patient identifiers.
   - **Domain separation**: `FHIR4SURE_AEAD_KEYS` and `sealed_context` remain strictly confined inside the controller's internal domain (e.g., HDS-certified hosting in France, Art. 32 / eHealth-compliant infrastructure in Belgium) and must never be transmitted to external model providers.
   - **Mandatory non-code prerequisites**: Production European deployment still requires an Art. 6 lawful basis + Art. 9(2) exception, an Art. 28 DPA (*zero retention / no training*), Chapter V safeguards (or EEA/self-hosted model residency), a completed Art. 35 DPIA, Art. 12–14 patient transparency, and Art. 22 human clinical oversight.

5. **EU-First Health Identifier Priority**:
   - Deterministic checksum layer prioritizes EU identifiers: Belgian `NISS` (mod-97), context/dashed Belgian `INAMI`/`RIZIV` (11-digit mod-97 & mod-89, mapped to `PRACTITIONER`; mod-83/79 noted as residual), French `NIR`/`INS` (mod-97 incl. `2A`/`2B`), context-anchored French `RPPS` (11-digit `10...` Luhn, mapped to `PRACTITIONER` to avoid false positives on lot/serial numbers), context-anchored French `FINESS` (9-char dept incl. Corsica `2A`/`2B` + Luhn, mapped to `ORGANIZATION`), and SEPA `IBAN` (ISO 13616 mod-97).
   - UK `NHS` and US `SSN` remain active as secondary defensive detectors for bilingual/cross-border clinical notes.

## Considered Options

### Option 1: `eu_gdpr_minimization` Default + `strict_safe_harbor` Secondary Profile (Chosen)
- **Pros**: Aligns default behavior with EU GDPR minimization and EDPB 01/2025, eliminates the `1900` clinical distortion, preserves lossless `Patient.birthDate` roundtrip, and keeps US Safe Harbor available via explicit profile selection.
- **Cons**: Requires maintaining two `age_strategy` branches (`eu_brackets` vs `safe_harbor`) and updating tests/datasets to verify both profiles.

### Option 2: Delete `strict_safe_harbor` Completely
- **Rejected**: Breaks backward compatibility and prevents side-by-side benchmarking against HIPAA Safe Harbor rules.

### Option 3: Cosmetic Rename Only (Keep `1900` / `1900-01-01` Under a GDPR Label)
- **Rejected**: Misrepresents GDPR minimization and preserves the `1900` clinical age distortion.

## Consequences

### Positive
- Eliminates `1900` / `1900-01-01` artifacts in EU default mode while preserving lossless `Patient.birthDate` rehydration for internal EHR workflows.
- Prevents `1900 kcal/j` corruption structurally and detects explicit prose ages > 89 (`âgé de 96 ans`, `94-year-old`).
- Closes Belgian/French provider & facility ID gaps (`INAMI`, `RPPS`, `FINESS`) and records declared `purpose` in every zero-PII audit manifest.

### Negative & Trade-offs
- External LLMs receive coarse age brackets (`[AGE_40_49]`, `[AGE_90_PLUS]`) instead of exact birth dates; prose `[AGE_*]` generalizations are intentionally irreversible (unlike lossless structured FHIR `birthDate` restoration). Clinical prompts requiring exact neonatal age in days must keep pediatric context in structured text outside `birthDate`.
- Context-free 9-digit (`FINESS`) and 11-digit (`RPPS` / unformatted `INAMI`) numbers in prose require label context (or canonical `X-XXXXX-XX-XXX` format for `INAMI`) so 9-digit Belgian landlines (`02/764.11.11`) and 11-digit vaccine lot numbers (`10001234565`) are never misclassified.

### Residual Risks
- In lightweight CI/default mode (`NullNerDetector`), unanchored third-party names in free prose still require `.[ner]` (`SpacyNerDetector`) or complete metadata anchoring (`H-01`).
- Rare-disease singling-out across combined free-text clinical facts remains a residual risk under `H-08`.

## Verification & CI Enforcement

- Nominal release gate (`fhir4sure gate --dataset datasets/synthetic_cases.json --json`) runs under `eu_gdpr_minimization` (`30/30` PASS, `purpose = "clinical_summarization"`).
- Dedicated unit and adversarial regression tests verify `Patient.birthDate` omission/lossless restoration, clinical age-bracket tokens, `research_ruo` quasi-ID enforcement, EU checksums (`NISS`, `INAMI`, `NIR`, `RPPS`, `FINESS`), and continued correctness of `strict_safe_harbor`.
