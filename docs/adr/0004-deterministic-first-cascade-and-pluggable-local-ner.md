# ADR-0004: Deterministic-First Cascade & Pluggable Local NER

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0005](0005-span-selective-collision-resolution-and-provenance-audit.md), [ADR-0007](0007-deterministic-eval-gate-and-risk-governance.md)
- **Governance Hazard IDs**: `H-01`, `H-03`, `H-10`

## Context and Problem Statement

Generic PII/NER engines frequently over-redact medical eponyms (*Bristol*, *Fitzpatrick*, *Takotsubo*, *Cushing*, *Glasgow*, *Parkinson*, *Gilbert*, *Berger*, *Wilson*) because they share surface forms with surnames or cities. Conversely, naive regex-only pipelines miss third-party names lacking honorifics in free prose or misspelled patient surnames (e.g., `Cusching`).

Crucially, **no external network or third-party API call** may ever occur before pseudonymization completes.

## Decision Drivers

1. **Zero external leakage**: 100% local execution prior to egress.
2. **No static eponym allowlist**: A permanent allowlist for `Cushing` or `Bristol` creates an immediate PII leak whenever a patient is named *Cushing* or lives in *Bristol*.
3. **Multi-jurisdiction precision**: Support bilingual FR/BE and EN clinical prose with mathematical checksum validation to avoid false positives on lab values or lot numbers.
4. **Spelling-variant resilience**: Real clinical notes contain accent drops and typos (*Takutsubo* vs *Takotsubo*, *Lasegue*, *Sjogren*, *Behcet*, *Alzeimer*).
5. **Lightweight deterministic CI + extensible prod NER**: Fast zero-ML default install for CI, with a real local NER adapter available as an optional extra.

## Decision Outcome

We implement a **100% local 4-layer deterministic-first detection cascade** emitting typed candidate spans `(start, end, role, confidence, source)`:

1. **Layer 1 — Structured Anchors & Bounded Fuzzy Matching**:
   - Extract known PII anchors from structured FHIR resources (`Patient`, `Practitioner`, `Organization`, `Location`) or raw metadata.
   - Apply exact, normalized (accent/case-folded), and **bounded fuzzy matching** (edit distance capped, minimum token length enforced) to catch typos like `Cusching` without matching unrelated short clinical words.
2. **Layer 2 — Multi-Jurisdiction Deterministic Detectors (Checksum-Validated)**:
   - **Belgium**: NISS (`XX.XX.XX-XXX.XX` and compact digits, validated with **mod 97** including 2000+ prefix rule).
   - **France**: NIR / INS (13 + 2 digits, validated with **mod 97** including Corsica `2A`/`2B` handling).
   - **UK**: NHS Number (10 digits, validated with **mod 11** check digit).
   - **US**: SSN (structural area/group/serial validation).
   - **Contacts & Civilities**: FR/BE/UK/US phone numbers, emails, IBAN (**mod 97**), street addresses, and honorific-anchored names (`M./Mme/Dr/Pr/Mr/Mrs/Ms + Name`).
3. **Layer 3 — Declarative Versioned FR/EN Eponym Lexicon + Hospital Overlay**:
   - Embedded versioned YAML/JSON lexicon (~60–80 curated high-value clinical eponyms; **no proprietary licensed SNOMED CT tables**), hashed (`lexicon_sha256`) at load time for provenance auditing.
   - Four clinical categories: `scale_score`, `pathology_syndrome`, `sign_maneuver`, `anatomy_procedure`.
   - Includes spelling/accent variants (`Takotsubo`/`Tako-tsubo`/`Takutsubo`, `Lasegue`, `Sjogren`, `Behcet`, `Alzeimer`), FR/EN syntactic trigger patterns (e.g., `syndrome/maladie/signe/score/échelle/phototype de ...`, numeric/Roman-numeral arguments like `Bristol 1–7`, `Fitzpatrick I–VI`, `Glasgow 3–15`), and `ambiguity_risk` metadata (`high` for frequent surnames/toponyms: `Gilbert`, `Berger`, `Bernard`, `Wilson`, `Bell`, `Murphy`, `Cushing`, `Parkinson`, `Bristol`, `Glasgow`, `Lyme`).
   - Supports an external **tenant/hospital overlay file** merged deterministically at startup.
4. **Layer 4 — Pluggable Local `NerDetector` Interface**:
   - Define a clean `NerDetector` protocol (`detect(text, language) -> list[SpanCandidate]`).
   - Ship `NullNerDetector` as default (zero heavy ML dependencies, 100% deterministic in CI) and `SpacyNerDetector` in optional extra `.[ner]` for production deployments processing unanchored free prose.

## Considered Options

### Option 1: Deterministic-First Cascade + Versioned Lexicon + Pluggable Local NER (Chosen)
- **Pros**: Fast, auditable, deterministic core; checksums prevent lab-code false positives; optional `.[ner]` handles unanchored prose.
- **Cons**: Requires maintaining the curated lexicon and documenting the `NullNerDetector` threat boundary.

### Option 2: Global Static Eponym Allowlist
- **Rejected**: Critical security flaw — leaks PII whenever a patient's name or city matches an allowlisted eponym.

### Option 3: Local LLM/SLM as Primary Detector
- **Rejected**: Non-deterministic, high latency/GPU footprint, and hard to audit or certify under Policy-as-Code gates.

### Option 4: Build-Time Scraping of Proprietary Terminologies (SNOMED CT / UMLS)
- **Rejected**: Introduces licensing constraints and external build dependencies.

## Consequences

### Positive
- Predictable, explainable span provenance for every detection.
- Hospital teams can extend eponyms via declarative YAML/JSON overlays without modifying Python code.

### Negative & Trade-offs
- **Explicit Threat Boundary**: When `.[ner]` is disabled (`NullNerDetector`), an unstructured third-party name absent from structured metadata and lacking any honorific (e.g., *"vu avec Kevin hier"*) will **not** be caught by deterministic rules alone. Production deployments ingesting unanchored free prose must enable `.[ner]` or enforce complete metadata anchoring.

### Residual Risks
- Novel or rare eponyms absent from both the core lexicon and hospital overlay may be treated as ambiguous or masked if they collide with a patient name (`H-01`, `H-03`, `H-10`).

## Verification & CI Enforcement

- Unit tests for checksum detectors (valid NISS/NIR/NHS/SSN/IBAN accepted; random/lab numbers rejected).
- Variant tests (`Takutsubo`, `Cusching`), hospital overlay merge tests, `NullNerDetector` + mocked `NerDetector` tests, and optional `.[ner]` smoke tests.
