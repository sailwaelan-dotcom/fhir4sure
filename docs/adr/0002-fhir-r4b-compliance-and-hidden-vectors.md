# ADR-0002: Official HL7 FHIR R4B Compliance & Hidden Vector Scrubbing

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0001](0001-dual-architecture-privacy-focus.md), [ADR-0003](0003-ephemeral-stateless-pseudonymization-and-aead.md), [ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)
- **Governance Hazard IDs**: `H-02`, `H-07`, `H-09`

## Context and Problem Statement

The `v0` prototype used a simplified, non-standard Pydantic schema (`entries` instead of `Bundle.entry`, custom `is_red_flag` fields, string `clinicalStatus` instead of `CodeableConcept`). A real intermediary between an internal healthcare system and an external model must speak **official HL7 FHIR R4B** (exposed over RESTful HL7 FHIR APIs) — not an invented dialect.

Furthermore, real-world FHIR payloads leak PII through **hidden vectors** that naive field-level scrubbers miss:
1. `Resource.text.div` (auto-generated XHTML narrative blocks echoing patient name and birth date).
2. `Reference.display` (e.g., `{"reference": "Patient/123", "display": "Jean Cushing"}`).
3. Arbitrary `extension` elements carrying free text.
4. `DocumentReference.content[].attachment.data` containing Base64-encoded clinical notes or uninspectable binary blobs (PDF, PNG, JPEG, DICOM).

Additionally, internal callers may send either **native HL7 FHIR R4B** bundles/resources or **raw unstructured clinical text** with optional patient metadata.

## Decision Drivers

1. **Wire-format fidelity**: Strict compliance with official HL7 FHIR R4B JSON schemas.
2. **Zero blind spots**: Every text-bearing FHIR path, including XHTML narratives and Base64 text attachments, must be traversed and scrubbed.
3. **Fail-closed binary safety**: Uninspectable binary attachments must never pass through to an external model.
4. **No pre-LLM clinical NLP extraction**: Accepting raw text must not require guessing structured `Condition`/`MedicationRequest` resources before calling the external model.

## Decision Outcome

1. **Official HL7 FHIR R4B Validation via `fhir.resources`**:
   - Pin and validate against `fhir.resources` **R4B** (Pydantic v2) so all ~140+ standard resources, `Bundle.entry[].resource`, `HumanName`, `Identifier`, `Reference`, `Narrative`, and `Attachment` conform to HL7 FHIR R4B.
   - Keep the recursive traversal and pseudonymization engine decoupled from `fhir.resources` model internals via clean JSON/dict structural walkers followed by strict R4B re-validation.
2. **Dual Ingestion → Single 100% HL7 FHIR R4B Output**:
   - **Native FHIR R4B Mode**: Accepts a valid HL7 FHIR R4B `Bundle` or standalone resource, scrubs structured PII fields + all embedded free-text fields, and returns a validated HL7 FHIR R4B payload.
   - **Raw Mode**: Accepts raw clinical text + optional structured patient/practitioner/location metadata, runs the exact same text pseudonymization pipeline, and encapsulates the cleaned text into a compliant HL7 FHIR R4B `Bundle` (`Patient` pseudonymized + `DocumentReference` carrying the cleaned narrative). **No local clinical NLP extraction** into `Condition`/`MedicationRequest` is performed pre-LLM.
3. **Mandatory Recursive Hidden-Vector Scrubbing**:
   - Traverse and scrub `Resource.text.div` (preserving safe XHTML tags while scrubbing text nodes), `Reference.display`, `extension[].valueString` / `valueMarkdown`, `note[].text`, `Observation.valueString`, and nested `Bundle` entries.
   - For `DocumentReference.content[].attachment.data` (and any `Attachment`): if `contentType` is textual (`text/plain`, `text/markdown`, `text/html`, `application/json`, `application/xml`), Base64-decode → scrub → re-encode cleanly.
4. **Fail-Closed Binary Rejection (`BLOCK_UNSUPPORTED_BINARY`)**:
   - Any non-textual binary attachment (`application/pdf`, `image/*`, `application/dicom`, `application/octet-stream`, or missing/undecodable `contentType`) is **rejected fail-closed** (HTTP `422` / `BLOCK_UNSUPPORTED_BINARY`) rather than forwarded uninspected.

## Considered Options

### Option 1: `fhir.resources` (R4B) + Decoupled Recursive Traversal (Chosen)
- **Pros**: Genuine HL7 FHIR R4B compliance on day one; eliminates homegrown schema drift; catches malformed payloads both at ingress and egress.
- **Cons**: Adds `fhir.resources` package weight (~20 MB) and import overhead.

### Option 2: Homegrown Pydantic v2 Subset of ~11 FHIR Resources
- **Rejected**: High maintenance burden and inevitable rejection of valid HL7 fields sent by real hospital EHRs.

### Option 3: Local NLP Extraction from Raw Text to Structured FHIR Before External Call
- **Rejected**: Adds latency and pre-LLM clinical omission/hallucination risk before the external model even sees the case.

## Consequences

### Positive
- Outbound payloads are guaranteed valid HL7 FHIR R4B.
- Eliminates classic FHIR leakage paths (`text.div`, `Reference.display`, `extension`, Base64 text).

### Negative & Trade-offs
- Binary clinical documents (scanned PDFs, images) cannot be forwarded directly and require an upstream OCR/text-extraction step outside this proxy.

### Residual Risks
- Custom FHIR extensions using obscure non-string complex types require recursive key-value walking to avoid missing nested string values (`H-02`, `H-07`, `H-09`).

## Verification & CI Enforcement

- Gate metric `fhir_r4_validity_rate == 1.0` validated via `fhir.resources` R4B on all proxy outputs.
- Dedicated adversarial tests for `Resource.text.div`, `Reference.display`, Base64 `text/plain` roundtrip, and fail-closed `BLOCK_UNSUPPORTED_BINARY` on simulated PDF/PNG attachments.
