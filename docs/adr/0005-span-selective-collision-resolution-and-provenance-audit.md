# ADR-0005: Span-Selective Collision Resolution & Provenance Audit

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0003](0003-ephemeral-stateless-pseudonymization-and-aead.md), [ADR-0004](0004-deterministic-first-cascade-and-pluggable-local-ner.md), [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md)
- **Governance Hazard IDs**: `H-01`, `H-03`, `H-04`

## Context and Problem Statement

When a patient's name, practitioner's name, or city collides with a clinical eponym — e.g.:
- Patient *Jean Cushing* evaluated for *syndrome de Cushing*,
- Patient *Jean Gilbert* with *maladie de Gilbert*,
- Patient *Claire Berger* with *maladie de Berger*,
- Patient living in *Bristol* with *échelle de Bristol type 6*,

naive strategies fail in three ways:
1. **Blanket redaction** (`"[PATIENT_1] présente un syndrome de [PATIENT_1]"`) destroys clinical meaning **and** creates a **reverse-inference PII leak**: an external LLM reading *"cortisol élevé, syndrome de [PATIENT_1]"* immediately infers the patient's surname is `Cushing`.
2. **Blanket non-eponymous clinical substitution** fails clinically because many high-frequency eponyms (*Crohn*, *Parkinson*, *Alzheimer*, *Apgar*, *Glasgow*, *Marfan*, *Fitzpatrick*) have no faithful non-eponymous equivalent.
3. **Naive substring leak auditing** (`token.value.lower() in serialized_output`, as in `v0`) flags preserved clinical eponyms as false-positive PII leaks whenever a collision occurs.

## Decision Drivers

1. **Zero direct PII leakage**: No span referring to a person, ID, or protected location may survive.
2. **Zero reverse-inference leakage**: Output tokens must never allow an external model to deduce a patient's name from a clinical context.
3. **Clinical fidelity**: Eponyms without lossless synonyms must remain intact when unambiguous.
4. **Fail-closed on true ambiguity**: Telegraphic notes that cannot be disambiguated must not gamble with patient privacy.

## Decision Outcome

1. **Three-State Span Conflict Arbiter (`PII`, `CLINICAL_EPONYM`, `AMBIGUOUS`)**:
   - **State 1 — Clear `PII`**: Structured PII fields (`Patient.name`, `Address.city`) and text spans anchored by PII syntax (`M. Cushing`, `habite à Bristol`) → pseudonymized (`[PATIENT_1]`, `[LOCATION_1]`).
   - **State 2 — Clear `CLINICAL_EPONYM` (Span-Selective Preservation)**: Even when colliding with a known PII anchor, an occurrence disambiguated by clinical syntax/lexicon (`syndrome de Cushing`, `maladie de Gilbert`, `échelle de Bristol type 6`, `Claude Bernard-Horner`, `Wilson's disease`, `Murphy's sign`) is **preserved intact**. Because `[PATIENT_1]` is never linked to that span, it leaks zero identity.
   - **State 3 — Unresolved `AMBIGUOUS` Collision**: When a colliding token appears in a telegraphic or context-poor span (e.g., *"Cushing stable à 3 mois"* for patient *Jean Cushing*, or *"Suivi Bristol"* for a *Bristol* resident):
     - **Default production policy (`BLOCK_CONFLICT`)**: Fail-closed — block outbound transmission (HTTP `422`) and emit a **kind-only** conflict audit record for internal human review or reformulation.
     - **Opt-in policy (`MASK_AMBIGUOUS`)**: Replace the ambiguous span with a distinct neutral placeholder **`[REDACTED_AMBIGUOUS]`**. **It is strictly forbidden to reuse `[PATIENT_1]`** (preventing reverse-inference correlation across sentences).
2. **Span-Aware Provenance Leak Auditing**:
   - Replace `v0` naive substring checks with a **span-aware provenance auditor** in the evaluation harness:
     - Verify zero surviving spans carry a `PII` role.
     - Verify any remaining surface occurrence of a colliding token in the output is provably covered by an audited `CLINICAL_EPONYM` decision span.
     - Verify zero `[PATIENT_i]` (or `[LOCATION_i]`) tokens appear inside a clinical eponym context.

## Considered Options

### Option 1: Span-Selective Preservation + Fail-Closed Ambiguity + Neutral `[REDACTED_AMBIGUOUS]` (Chosen)
- **Pros**: Preserves clinical fidelity for *Crohn/Parkinson/Apgar/Fitzpatrick/Cushing*; prevents reverse-inference leaks; auditable per span.
- **Cons**: Requires span-aware provenance tracking and may block telegraphic notes until reformulated under default `BLOCK_CONFLICT`.

### Option 2: Blanket Redaction of All Colliding Occurrences
- **Rejected**: Destroys clinical semantics and leaks identity via reverse inference (`syndrome de [PATIENT_1]`).

### Option 3: Blanket Non-Eponymous Clinical Substitution
- **Rejected**: Clinically lossy or impossible for eponyms lacking standard synonyms (*Apgar*, *Glasgow*, *Fitzpatrick*, *Crohn*, *Parkinson*).

### Option 4: Default to Eponym Preservation on Ambiguity
- **Rejected**: Leaks direct PII on telegraphic notes (*"Rappeler Cushing"*).

## Consequences

### Positive
- Solves the core collision dilemma rigorously without sacrificing either clinical accuracy or privacy.

### Negative & Trade-offs
- Telegraphic hospital shorthand during a surname/city collision will trigger HTTP `422 BLOCK_CONFLICT` under strict default policy.

### Residual Risks
- Adversarial or highly unusual phrasing could still misclassify an edge span if neither syntactic triggers nor local NER provide sufficient context (`H-01`, `H-03`, `H-04`).

## Verification & CI Enforcement

- Gate metrics: `eponym_preservation_rate == 1.0`, `collision_resolution_accuracy == 1.0`, `pii_leak_rate == 0.0` (span-aware + anti-reverse-inference invariant).
- Test cases covering single collisions, multi-collisions in the same sentence (*"M. Cushing présente un syndrome de Cushing et une échelle de Bristol 4"*), and telegraphic ambiguity under both `BLOCK_CONFLICT` and `MASK_AMBIGUOUS`.
