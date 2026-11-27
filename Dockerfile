# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Build stage: resolve runtime dependencies and build a wheel.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --upgrade pip \
    && python -m pip wheel --wheel-dir=/wheels .

# ---------------------------------------------------------------------------
# Runtime stage: non-root, no build toolchain, no PII persistence.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system --gid 10001 fhir4sure \
    && useradd --system --uid 10001 --gid fhir4sure --no-create-home fhir4sure

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

# Runtime environment variables:
#   FHIR4SURE_AEAD_KEYS (required outside FHIR4SURE_ENV=dev)
#   FHIR4SURE_AEAD_ACTIVE_KID (optional, defaults to first key)
#   FHIR4SURE_AEAD_REVOKED_KIDS (optional comma-separated list)
#   FHIR4SURE_NER_BACKEND=null|spacy (optional, default: null)
#   FHIR4SURE_UPSTREAM_ADAPTER=none|http|echo (optional, default: none)
#   FHIR4SURE_MAX_BODY_BYTES=1048576 (optional, default: 1 MiB)
WORKDIR /app
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["uvicorn", "fhir4sure.api:app", "--host", "0.0.0.0", "--port", "8000"]
