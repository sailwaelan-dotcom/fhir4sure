# ADR-0003: Ephemeral Stateless Pseudonymization & AEAD `sealed_context`

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Souhail El-Alaoui
- **Related ADRs**: [ADR-0002](0002-fhir-r4b-compliance-and-hidden-vectors.md), [ADR-0005](0005-span-selective-collision-resolution-and-provenance-audit.md), [ADR-0006](0006-safe-harbor-clinical-integrity-and-kind-only-ops.md)
- **Governance Hazard IDs**: `H-06`, `H-08`

## Context and Problem Statement

External clinical reasoning often depends on temporal intervals (e.g., *"fever 3 days post-op, cortisol measured 14 days prior"*) and entity coreference (*Patient A vs Practitioner B*). Blind one-way deletion breaks clinical reasoning and prevents re-hydrating the external model's response for the internal EHR.

Conversely, persisting a patient re-identification vault in a database or Redis creates a high-value PII target, retention liabilities, and operational complexity. At the same time, keeping a mapping solely in server RAM breaks 2-step HTTP workflows behind a multi-pod Kubernetes load balancer.

## Decision Drivers

1. **Legal precision (GDPR Art. 4(5))**: Reversible per-request mapping is **pseudonymization**, not irreversible anonymization; architecture must minimize blast radius while remaining honest about DPA/SCC requirements.
2. **Zero server-side PII persistence**: No database, no Redis, no disk cache storing PII mappings.
3. **Horizontal scalability**: Multi-worker / multi-pod FastAPI deployments must work without sticky sessions.
4. **Clinical timeline preservation**: Preserve relative date intervals via coherent per-request date-shifting.
5. **Adversarial rehydration safety**: External model hallucinations or tampered contexts must never crash or corrupt clinical output.

## Decision Outcome

1. **Ephemeral Per-Request Pseudonymization**:
   - Generate typed placeholders scoped to a single request: `[PATIENT_1]`, `[PRACTITIONER_1]`, `[ORGANIZATION_1]`, `[LOCATION_1]`, `[NATIONAL_ID_1]`, `[PHONE_1]`, `[EMAIL_1]`, `[IBAN_1]`, `[ADDRESS_1]`.
   - Generate a cryptographically random per-request day offset $\Delta \in [-180, -30] \cup [30, 180]$ in RAM to coherently shift clinical dates (`YYYY-MM-DD`, `DD/MM/YYYY`, ISO timestamps) while preserving exact intervals.
   - **Zero disk persistence, zero database, zero Redis.**
2. **Dual Production Integration Surface (Python SDK + FastAPI Microservice)**:
   - **Mode A — Single-Flight Pass-Through (`POST /v1/proxy/forward`)**: Pseudonymizes in RAM, invokes a pluggable upstream LLM adapter, optionally rehydrates the response in the same HTTP call, and purges the mapping in a `finally` block.
   - **Mode B — Stateless 2-Step (`POST /v1/pseudonymize` → `POST /v1/rehydrate`)**: Returns an opaque **`sealed_context`** encrypted with **AES-256-GCM (AEAD)** to the internal caller only. Any pod sharing the environment keyset can rehydrate the response statelessly.
3. **AEAD Key Rotation & Short TTL**:
   - `sealed_context` embeds `kid` (key ID), `issued_at`, `expires_at` (short default TTL, e.g., `300s`), and nonce; authenticated via AES-256-GCM.
   - Support multi-key rotation (`FHIR4SURE_AEAD_KEYS` JSON/env map of `kid -> base64 key` + `FHIR4SURE_AEAD_ACTIVE_KID`) so rolling keys does not drop in-flight requests, while revoked `kid`s fail closed immediately.
4. **Hardened Rehydration Rules**:
   - Fail closed (HTTP `422` / `401`) on expired TTL, GCM tag verification failure, malformed payload, or unknown/revoked `kid`.
   - Unknown or LLM-hallucinated placeholders (e.g., `[PATIENT_99]`) are **left untouched** and flagged in the audit manifest — never raising an unhandled exception or substituting wrong data.
   - Rehydration only replaces exact minted tokens from the request's mapping table and never touches preserved clinical eponyms.

## Considered Options

### Option 1: Ephemeral RAM + Stateless AEAD `sealed_context` (Chosen)
- **Pros**: Zero PII at rest; horizontally scalable across stateless pods; supports both pass-through and caller-orchestrated LLM workflows.
- **Cons**: Requires strict caller discipline so `sealed_context` never leaves the internal trust boundary.

### Option 2: Persistent Encrypted Vault (Postgres / Redis)
- **Rejected**: Introduces persistent PII storage, key/retention lifecycle burden, and stateful infrastructure dependencies.

### Option 3: One-Way Redaction Only
- **Rejected**: Breaks internal correlation/rehydration workflows and degrades temporal reasoning if dates are stripped instead of shifted.

### Option 4: Server-Memory Session Store Across 2-Step Calls
- **Rejected**: Fails in multi-worker / multi-pod production deployments without sticky sessions.

## Consequences

### Positive
- Minimal PII blast radius: mappings exist only in transient RAM or caller-held short-lived AEAD envelopes.
- Seamless deployment behind stateless load balancers.

### Negative & Trade-offs
- Date-shifting changes absolute calendar seasonality/day-of-week if external reasoning depends on exact public holidays or season.

### Residual Risks
- If the internal caller accidentally forwards `sealed_context` to the external model or logs it in plaintext, encryption keys protect confidentiality only as long as the AEAD keyset remains secure in Secret Manager/KMS (`H-06`, `H-08`).

## Verification & CI Enforcement

- Gate metric `roundtrip_rehydration_rate == 1.0`.
- Adversarial crypto & rehydration tests: expired TTL rejection, 1-bit ciphertext/tag tamper rejection, multi-key `kid` rotation + revoked `kid` rejection, and safe handling of LLM-hallucinated `[PATIENT_99]` placeholders.
