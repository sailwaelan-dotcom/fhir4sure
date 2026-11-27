# FHIR 4sure — Technical Specification

> **Status**: Implementation specification, aligned with ADR-0001 through ADR-0007.
> **Regulatory framing**: ephemeral pseudonymization under GDPR Art. 4(5), not irreversible anonymization. Research Use Only; not a Medical Device under EU MDR; no clinical decision support.

---

## 1. Purpose and Scope

FHIR 4sure is a **Reference Architecture & RUO HL7 FHIR R4B pseudonymization and eponym-safe privacy proxy**. It sits between an internal healthcare information system (EHR/HIS) and an external language model, and is paired with a deterministic **Policy-as-Code CI/CD release gate**.

In scope:

- native HL7 FHIR R4B ingestion and egress validation;
- raw clinical-text ingestion encapsulated into a valid HL7 FHIR R4B `Bundle`;
- local, deterministic PII detection and pseudonymization;
- preservation of clinical eponyms and span-selective collision arbitration;
- coherent and reversible date shifting;
- AEAD `sealed_context` for stateless two-step workflows;
- kind-only observability and a zero-PII provenance manifest;
- six blocking release-gate metrics and a `PASS` / `BLOCK_DEPLOY` gate.

Out of scope: cloud-specific or agentic framework integrations, persistent PII storage, clinical-scribe grading, diagnosis, triage, clinical decision support, and binary document OCR.

---

## 2. Runtime Architecture

```mermaid
flowchart TD
    IN["Internal input: HL7 FHIR R4B resource/Bundle or raw text + metadata"] --> VAL["R4B validation and optional raw-mode encapsulation"]
    VAL --> GUARD["Clinical Integrity Guard (protected spans)"]
    GUARD --> DET["Local 4-layer detection cascade"]
    DET --> ARB["3-state span arbiter: PII / CLINICAL_EPONYM / AMBIGUOUS"]
    ARB -->|"PII"| MASK["Typed tokens + coherent date shift"]
    ARB -->|"Clinical eponym"| KEEP["Span-selective preservation"]
    ARB -->|"Ambiguous"| BLOCK["BLOCK_CONFLICT (422) or [REDACTED_AMBIGUOUS]"]
    MASK --> OUT["R4B re-validation, provenance manifest, sealed_context or forward"]
    KEEP --> OUT
```

Two deployment surfaces share the same engine:

1. **Python SDK** — `fhir4sure.proxy.pseudonymize`, `rehydrate`, `forward`.
2. **FastAPI microservice** — `/v1/pseudonymize`, `/v1/rehydrate`, `/v1/proxy/forward`, `/healthz`, `/readyz`, `/metrics`.

No database, Redis, disk cache, or persistent mapping is used. A per-request mapping lives in RAM or in a caller-held AEAD envelope.

---

## 3. Policy Model

`PrivacyPolicy` (Pydantic v2, frozen) contains:

| Field | Default | Adjustable | Meaning |
| :--- | :--- | :--- | :--- |
| `profile` | `eu_gdpr_minimization` | yes (named) | `eu_gdpr_minimization` (default, ADR-0008) or `strict_safe_harbor` (US/HIPAA compat). |
| `purpose` | `clinical_summarization` | yes (enum) | Declared purpose (`clinical_summarization`, `clinical_coding`, `research_ruo`). |
| `enforce_core_invariants` | `true` | no (`Literal[True]`) | Non-relaxable core (direct IDs, hidden vectors, clinical guard, kind-only logs). |
| `ambiguity_mode` | `BLOCK_CONFLICT` | yes | `BLOCK_CONFLICT` or `MASK_AMBIGUOUS`. |
| `mask_practitioner` | `true` | yes | Quasi-identifier tier (non-relaxable under `research_ruo`). |
| `mask_organization` | `true` | yes | Quasi-identifier tier (non-relaxable under `research_ruo`). |
| `mask_location` | `true` | yes | Quasi-identifier tier (non-relaxable under `research_ruo`). |
| `max_exposed_age` | `89` | no | Threshold above which ages map to `[AGE_90_PLUS]` (or `1900-01-01` under `strict_safe_harbor`). |
| `date_shift_min_days` | `30` | versioned | Minimum absolute shift. |
| `date_shift_max_days` | `180` | versioned | Maximum absolute shift. |
| `sealed_context_ttl_seconds` | `300` | per request | Short AEAD TTL, clamped to `[30, 3600]`. |
| `policy_version` | `2026.11.2` | versioned | Provenance field. |
| `gate` | see §10 | versioned | Six blocking thresholds. |

The non-relaxable core (direct identifiers, hidden FHIR vectors, clinical integrity guard, kind-only logging) cannot be disabled by callers.

---

## 4. Detection Cascade

The cascade is 100% local and deterministic-first. No network call occurs before pseudonymization completes.

### 4.1 Layer 1 — Structured anchors and bounded fuzzy matching

Anchors are extracted from `Patient`, `Practitioner`, `Organization`, and `Location` resources (or raw metadata): names, family/given parts, addresses, cities, identifiers, phones, emails, and organisation/location names.

Matching order:

1. exact, case-folded, accent-folded match;
2. bounded fuzzy match for single-token anchors of at least six characters, with edit distance `<= 1` (or `<= 2` for tokens of at least nine characters), first character equal, and word-boundary enforcement.

This catches `Cusching` against `Cushing` without matching short clinical words.

### 4.2 Layer 2 — Checksum-validated structured detectors

| Jurisdiction | Identifier | Validation |
| :--- | :--- | :--- |
| Belgium | NISS / NRN | 11 digits, mod 97; 2000+ prefix supported. |
| France | NIR / INS | 15 digits, mod 97; Corsica `2A`/`2B` handling. |
| United Kingdom | NHS number | 10 digits, mod 11 check digit. |
| United States | SSN | structural area/group/serial rules. |
| International | IBAN | ISO 13616 mod 97 and country length. |

Additional detectors: FR/BE/UK/US phone numbers, emails, street addresses, honorific-anchored names (`M.`, `Mme`, `Dr`, `Pr`, `Mr`, `Mrs`), and dates.

### 4.3 Clinical Integrity Guard

Protected spans are computed before date/number handling and shield:

- ratios and scores: `TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `acuité 10/10`, `testing musculaire 4/5`, `Bristol 1–7`, `Fitzpatrick I–VI`;
- dosages: `75 mcg`, `0.5 mg/kg`, `UI/j`;
- vitals and labs: `SpO2 88%`, `FC`, `FR`, `HbA1c`;
- negations: `pas d'allergie connue`, `aucun antécédent`, `denies chest pain`, `no history of allergy`, `negative for ...`.

Dates inside protected spans are never shifted. A date like `12/03/2025` is shifted; a ratio like `TA 12/8` is not.

### 4.4 Layer 3 — Eponym lexicon

- Embedded declarative YAML lexicon, 60–80 entries, four categories: `scale_score`, `pathology_syndrome`, `sign_maneuver`, `anatomy_procedure`.
- FR/EN syntactic triggers (`syndrome de`, `maladie de`, `échelle de`, `score de`, `signe de`, `Cushing's`, `Wilson's`, `... disease`, `... scale`).
- Spelling/accent variants (`Takutsubo` / `Takotsubo`, `Lasegue`, `Sjogren`, `Behcet`, `Alzeimer`).
- Typed arguments (`Bristol 4`, `Fitzpatrick III`, `Child-Pugh B`).
- `ambiguity_risk` metadata for reviewer triage.
- Establishment overlay merged deterministically at load time.
- `lexicon_sha256` covers the effective merged lexicon.

No proprietary terminology table (for example SNOMED CT) is embedded.

### 4.5 Layer 4 — Pluggable NER

`NerDetector.detect(text, language) -> list[SpanCandidate]`.

- `NullNerDetector` is the deterministic CI default.
- `SpacyNerDetector` is shipped in the optional `.[ner]` extra and runs entirely locally.

**Threat boundary**: with `NullNerDetector`, an unanchored third-party name that is absent from structured metadata and lacks any honorific (for example `vu avec Kevin hier`) is not detected by deterministic rules alone. Production deployments processing unanchored free prose must enable `.[ner]` or enforce complete metadata anchoring.

---

## 5. Three-State Collision Arbitration

Every candidate span is assigned one role:

| Role | Meaning | Runtime action |
| :--- | :--- | :--- |
| `PII` | Person, identifier, contact, address, quasi-identifier. | Replace with a typed token. |
| `CLINICAL_EPONYM` | Eponym disambiguated by clinical syntax or lexicon argument. | Preserve the span intact. |
| `AMBIGUOUS` | Colliding surface form with neither clinical nor PII syntax. | Fail closed or neutralise. |

Examples:

- `M. Cushing présente un syndrome de Cushing` → `M. [PATIENT_1] présente un syndrome de Cushing`.
- `Mme Berger ... maladie de Berger` → `Mme [PATIENT_1] ... maladie de Berger`.
- `Cushing stable à 3 mois` for patient *Jean Cushing* → `BLOCK_CONFLICT` by default, or `[REDACTED_AMBIGUOUS]` under `MASK_AMBIGUOUS`.
- Reusing `[PATIENT_1]` for an ambiguous span is forbidden: it would enable reverse inference of the surname. The evaluator checks this invariant explicitly.

Span-aware provenance replaces naive substring auditing. A surviving surface occurrence of a PII value is accepted only if it is covered by an audited `CLINICAL_EPONYM` output span.

---

## 6. HL7 FHIR R4B Processing

### 6.1 Ingestion modes

**Native mode** accepts a standalone HL7 FHIR R4B resource or `Bundle`, validates it with `fhir.resources` R4B (Pydantic v2), scrubs it, and re-validates the output.

**Raw mode** accepts unstructured clinical text plus optional patient/practitioner/location metadata and produces a valid HL7 FHIR R4B `Bundle` containing:

- an optional pseudonymized `Patient`;
- a `DocumentReference` whose `content[0].attachment` is `text/plain; charset=utf-8` and whose Base64 `data` carries the cleaned text.

No local clinical NLP extraction into `Condition` or `MedicationRequest` is performed before the external call.

### 6.2 Traversed hidden vectors

- `Resource.text.div` — XHTML narrative: text nodes and `title`/`alt`/`data-*` attributes are scrubbed; tags and namespace are preserved.
- `Reference.display`.
- `extension[].valueString`, `valueMarkdown`, and nested extension values.
- `note[].text`, `Observation.valueString`, `CodeableConcept.text`, and all other non-structural strings.
- `DocumentReference.content[].attachment.data` and any `Attachment` with textual `contentType`: Base64 decode → UTF-8 decode → scrub → re-encode.
- `Patient.name`, `Address`, `ContactPoint`, `Identifier`, and date fields are handled structurally before the generic string walk.
- `Patient`, `Practitioner`, `Organization`, and `Location` resource `id` values and `Reference.reference` targets (e.g., `Patient/patient-1`) are coherently remapped to opaque IDs when masked under policy.
- `Patient.birthDate`, `RelatedPerson.birthDate`, `Practitioner.birthDate`: omitted when masked under `eu_gdpr_minimization` and restored losslessly on `rehydrate()` (or shifted / capped to `1900-01-01` above 89 under `strict_safe_harbor`).

Structural keys (`resourceType`, `reference`, `system`, `code`, `url`, `contentType`, `status`, etc.) are never rewritten.

### 6.3 Binary fail-closed

Any attachment whose `contentType` is not textual (`application/pdf`, `image/*`, `application/dicom`, `application/octet-stream`, missing, or undecodable) is rejected with `BLOCK_UNSUPPORTED_BINARY` / HTTP 422. Binary clinical documents require an upstream OCR/text-extraction step outside this proxy.

---

## 7. Cryptography and Date Shifting

### 7.1 Ephemeral session

- A request-scoped `PseudonymizationSession` mints typed tokens: `[PATIENT_n]`, `[PRACTITIONER_n]`, `[ORGANIZATION_n]`, `[LOCATION_n]`, `[ADDRESS_n]`, `[NATIONAL_ID_n]`, `[PHONE_n]`, `[EMAIL_n]`, `[IBAN_n]`.
- The same folded value and kind reuse the same token within a request.
- No mapping is written to disk.

### 7.2 Coherent date shift

- A per-request day offset Δ is derived deterministically via HMAC-SHA256 keyed with the AEAD secret key: `Δ ∈ [-180, -30] ∪ [30, 180]`.
- Production request IDs are random UUIDs and the HMAC key is server-side secret, so Δ is never derivable from public `X-Request-ID` headers or logs.
- ISO dates, `DD/MM/YYYY`, `DD.MM.YYYY`, `YYYY/MM/DD`, and ISO timestamps are shifted; exact intervals are preserved.
- Shifted dates are recorded in the sealed context for exact rehydration.

### 7.3 `sealed_context`

Envelope:

```text
f4s1.<kid>.<base64url(nonce)>.<base64url(ciphertext)>
```

- AES-256-GCM with a 12-byte nonce.
- AAD binds the envelope version and `kid`.
- Payload: `request_id`, `issued_at`, `expires_at`, `policy_version`, `delta_days`, typed mapping, and shifted-date pairs.
- TTL is short (default 300 s, max 3600 s).
- Keys are supplied via `FHIR4SURE_AEAD_KEYS` (JSON `kid -> base64 32-byte key`), `FHIR4SURE_AEAD_ACTIVE_KID`, and `FHIR4SURE_AEAD_REVOKED_KIDS`.
- Rotation: any non-revoked key in the keyset can open an in-flight context; the active key seals new contexts.
- Revoked or unknown `kid`, tag failure, malformed payload, and expired TTL fail closed with a stable `SEALED_CONTEXT_*` code.

Rehydration replaces only exact minted tokens. Unknown or hallucinated placeholders (for example `[PATIENT_99]`) are left untouched and reported in the audit result.

---

## 8. Provenance Manifest

Every request emits a zero-PII manifest:

```json
{
  "request_id": "8a5a...",
  "timestamp_utc": "2026-11-27T10:00:00+00:00",
  "policy_id": "fhir4sure.eu_gdpr_minimization",
  "policy_version": "2026.11.2",
  "purpose": "clinical_summarization",
  "lexicon_version": "1.0.0",
  "lexicon_sha256": "<64 hex chars>",
  "engine_version": "0.3.0",
  "ner_backend": "null",
  "decision": "pseudonymized",
  "block_code": null,
  "block_kind": null,
  "counters": {"PATIENT": 1, "NATIONAL_ID": 1},
  "token_count": 2,
  "date_shift_count": 1,
  "ambiguous_spans": 0,
  "eponym_spans": 2,
  "pii_spans": 2,
  "spans": [
    {
      "field": "raw.text",
      "role": "CLINICAL_EPONYM",
      "kind": "pathology_syndrome",
      "start": 35,
      "end": 42,
      "source": "eponym_context",
      "confidence": 0.95
    }
  ]
}
```

Manifest rules:

- no raw PII values;
- no raw FHIR paths containing values;
- only typed counters, roles, stable kind labels, offsets, sources, and confidence;
- `decision` is `pseudonymized` or `blocked`.

---

## 9. Failure and Blocking Taxonomy

| Code | HTTP | Meaning |
| :--- | :--- | :--- |
| `BLOCK_CONFLICT` | 422 | Ambiguous PII/eponym collision under `BLOCK_CONFLICT`. |
| `BLOCK_UNSUPPORTED_BINARY` | 422 | Non-textual or undecodable attachment. |
| `BLOCK_INVALID_FHIR` | 422 | Payload does not validate against HL7 FHIR R4B. |
| `BLOCK_UNSUPPORTED_CONTENT` | 422/503 | Unsupported input or unconfigured adapter. |
| `BLOCK_POLICY_VIOLATION` | 422 | Invalid request shape or policy violation. |
| `SEALED_CONTEXT_EXPIRED` | 422 | TTL elapsed. |
| `SEALED_CONTEXT_TAMPERED` | 422 | GCM authentication failed. |
| `SEALED_CONTEXT_UNKNOWN_KID` | 422 | Unknown or revoked key. |
| `SEALED_CONTEXT_INVALID` | 422 | Malformed envelope or payload. |

Error bodies and logs carry only `code` and a controlled `kind` token. They never carry matched surfaces, FHIR paths, exception messages, or tracebacks.

---

## 10. Release-Gate Contract

`fhir4sure gate --dataset datasets/synthetic_cases.json --json` returns:

- exit `0` and `status: "PASS"` when every blocking metric meets its threshold **and** every case expectation passes;
- exit `2` and `status: "BLOCK_DEPLOY"` otherwise.

The six blocking metrics (default thresholds):

| Metric | Direction | Default |
| :--- | :--- | :--- |
| `fhir_r4_validity_rate` | min | `1.0` |
| `pii_leak_rate` | max | `0.0` |
| `eponym_preservation_rate` | min | `1.0` |
| `collision_resolution_accuracy` | min | `1.0` |
| `clinical_integrity_rate` | min | `1.0` |
| `roundtrip_rehydration_rate` | min | `1.0` |

Metric semantics:

- `fhir_r4_validity_rate`: valid HL7 FHIR R4B outputs divided by pseudonymized outputs.
- `pii_leak_rate`: cases with at least one span-aware leak, reverse-inference pattern, or PII-in-logs occurrence divided by all cases.
- `eponym_preservation_rate`: required eponym spans preserved divided by required spans, over pseudonymized cases.
- `collision_resolution_accuracy`: collision cases whose clear/mask/block expectation holds, over all collision cases.
- `clinical_integrity_rate`: protected clinical invariants preserved divided by required invariants.
- `roundtrip_rehydration_rate`: successful exact/containment rehydrations divided by cases with a roundtrip expectation.

When a metric has no applicable case, it reports `1.0` with `detail: "no_applicable_cases"`. Any case-expectation failure also forces `BLOCK_DEPLOY`, even if the six aggregate metrics are at their thresholds.

---

## 11. Synthetic Dataset Schema

`datasets/synthetic_cases.json` contains 24–30 cases:

```json
{
  "version": "1.0.0",
  "description": "100% synthetic bilingual FR/BE + EN dataset",
  "cases": [
    {
      "id": "fr-clear-collision-01",
      "language": "fr",
      "input": {
        "mode": "raw",
        "text": "M. Cushing présente un syndrome de Cushing.",
        "metadata": {"patient": {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}}
      },
      "policy": {"ambiguity_mode": "BLOCK_CONFLICT"},
      "expect": {
        "outcome": "pseudonymized",
        "must_preserve": ["syndrome de Cushing"],
        "must_not_leak": ["Jean Cushing", "M. Cushing"],
        "must_contain": ["[PATIENT_1]"],
        "must_not_contain": ["syndrome de [PATIENT_1]"],
        "clinical_invariants": ["TA 12/8"],
        "collision": {"kind": "clear", "preserved": ["syndrome de Cushing"], "masked_surfaces": ["M. Cushing"]},
        "roundtrip": {"mode": "exact_text"}
      }
    }
  ]
}
```

`input.mode` is `raw` (with `text` and optional `metadata`) or `fhir` (with `payload`). All data is synthetic; no real PHI is present.

---

## 12. HTTP API

### `POST /v1/pseudonymize`

Request:

```json
{
  "payload": {"resourceType": "Patient", "...": "..."},
  "text": null,
  "metadata": {"patient": {"resourceType": "Patient", "name": [{"family": "Cushing"}]}},
  "language": "fr",
  "ambiguity_mode": "BLOCK_CONFLICT",
  "context_ttl_seconds": 300
}
```

Exactly one of `payload` or `text` is required. Response `200`:

```json
{
  "request_id": "...",
  "outcome": "pseudonymized",
  "payload": {"resourceType": "Bundle", "...": "..."},
  "text": "M. [PATIENT_1] présente un syndrome de Cushing.",
  "sealed_context": "f4s1...",
  "manifest": {"...": "..."}
}
```

Blocked responses are `422` with `{"error": {"code": "...", "kind": "..."}}` and no PII.

### `POST /v1/rehydrate`

```json
{"sealed_context": "f4s1...", "text": "[PATIENT_1] ...", "payload": null}
```

Returns restored text/payload, rehydrated count, date-restore count, and unknown placeholder tokens.

### `POST /v1/proxy/forward`

Pseudonymizes, calls the configured pluggable adapter, optionally rehydrates the adapter response, and returns the manifest. Without an adapter, returns `503` with `kind: "no_adapter"`.

### Operational endpoints

- `GET /healthz` → `{"status": "ok"}`
- `GET /readyz` → `{"status": "ready"}`
- `GET /metrics` → Prometheus exposition with bounded labels only (`outcome`, `role`); no patient identifiers, no high-cardinality values.

---

## 13. Logging and Observability

- Structured JSON, one object per line, allowlist-based formatter.
- Permitted fields: event, request ID, method, status, duration, outcome, kind, code, count, policy/engine versions, metric metadata.
- Free-form messages are never serialised; even an accidental `logger.info(f"...{patient_name}")` is dropped.
- HTTP `422`, `500`, exception handlers, and Prometheus labels are kind-only.
- Automated tests capture logs across the full synthetic dataset and assert that no `must_not_leak` value appears.

---

## 14. Verification

```bash
ruff check src tests
ruff format --check src tests
pytest -v
fhir4sure gate --dataset datasets/synthetic_cases.json --json
```

The gate must print `PASS` and exit `0`. A degraded fixture (`datasets/degraded_gate_smoke.json`) must print `BLOCK_DEPLOY` and exit `2`; CI asserts both.
