"""FastAPI surface for the HL7 FHIR R4B privacy proxy.

Endpoints:
``POST /v1/pseudonymize``, ``POST /v1/rehydrate``, ``POST /v1/proxy/forward``,
``GET /healthz``, ``GET /readyz``, ``GET /metrics``.

Every error body and log line is kind-only: no raw PII, no FHIR path values,
no exception messages (ADR-0006 / hazard ``H-07``).
"""

from __future__ import annotations

import os
import time
import uuid
from contextlib import suppress
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from fhir4sure import __version__
from fhir4sure.crypto import KeyRing, SealedContextError
from fhir4sure.detectors.ner import NerDetector, load_ner_from_env
from fhir4sure.errors import BlockCode, ErrorKind, Fhir4SureError
from fhir4sure.lexicon.loader import EponymLexicon
from fhir4sure.logging_utils import get_logger, log_event
from fhir4sure.policy import (
    DEFAULT_POLICY,
    AmbiguityMode,
    PolicyProfile,
    PrivacyPolicy,
    ProcessingPurpose,
)
from fhir4sure.proxy import (
    LlmAdapter,
    forward,
    get_default_lexicon,
    load_adapter_from_env,
    pseudonymize,
    rehydrate,
)

_LOGGER = get_logger("fhir4sure.api")


class PseudonymizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any] | None = None
    text: str | None = None
    metadata: dict[str, Any] | None = None
    language: Literal["fr", "en", "auto"] = "fr"
    profile: PolicyProfile | None = None
    purpose: ProcessingPurpose | None = None
    ambiguity_mode: AmbiguityMode | None = None
    mask_practitioner: bool | None = None
    mask_organization: bool | None = None
    mask_location: bool | None = None
    context_ttl_seconds: int | None = Field(default=None, ge=30, le=3600)

    @model_validator(mode="after")
    def _exactly_one_input(self) -> PseudonymizeRequest:
        if (self.payload is None) == (self.text is None):
            raise ValueError("exactly one of payload or text is required")
        if self.purpose is ProcessingPurpose.RESEARCH_RUO and (
            self.mask_practitioner is False
            or self.mask_organization is False
            or self.mask_location is False
        ):
            raise ValueError("research_ruo purpose requires masking all quasi-identifiers")
        return self

    def policy(self, base: PrivacyPolicy) -> PrivacyPolicy:
        if base.purpose is ProcessingPurpose.RESEARCH_RUO:
            if self.purpose is not None and self.purpose is not ProcessingPurpose.RESEARCH_RUO:
                raise Fhir4SureError(BlockCode.BLOCK_POLICY_VIOLATION, ErrorKind.INVALID_REQUEST)
            if (
                self.mask_practitioner is False
                or self.mask_organization is False
                or self.mask_location is False
            ):
                raise Fhir4SureError(BlockCode.BLOCK_POLICY_VIOLATION, ErrorKind.INVALID_REQUEST)
        updates: dict[str, Any] = {}
        if self.profile is not None:
            updates["profile"] = self.profile
        if self.purpose is not None:
            updates["purpose"] = self.purpose
        if self.ambiguity_mode is not None:
            updates["ambiguity_mode"] = self.ambiguity_mode
        if self.mask_practitioner is not None:
            updates["mask_practitioner"] = self.mask_practitioner
        if self.mask_organization is not None:
            updates["mask_organization"] = self.mask_organization
        if self.mask_location is not None:
            updates["mask_location"] = self.mask_location
        if not updates:
            return base
        try:
            return PrivacyPolicy(**{**base.model_dump(), **updates})
        except ValidationError as exc:
            raise Fhir4SureError(
                BlockCode.BLOCK_POLICY_VIOLATION, ErrorKind.INVALID_REQUEST
            ) from exc


class ForwardRequest(PseudonymizeRequest):
    rehydrate_response: bool = True


class RehydrateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sealed_context: str = Field(min_length=16)
    text: str | None = None
    payload: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _at_least_one_output(self) -> RehydrateRequest:
        if self.text is None and self.payload is None:
            raise ValueError("text or payload is required")
        return self


class PseudonymizeResponse(BaseModel):
    request_id: str
    outcome: str
    payload: dict[str, Any] | None
    text: str | None
    sealed_context: str | None
    manifest: dict[str, Any]


class RehydrateResponse(BaseModel):
    request_id: str
    text: str | None
    payload: dict[str, Any] | None
    rehydrated_count: int
    date_restored_count: int
    unknown_placeholders: list[str]


class ForwardResponse(BaseModel):
    request_id: str
    outcome: str
    response: str | dict[str, Any] | None
    pseudonymized_text: str | None
    manifest: dict[str, Any]


class ErrorDetail(BaseModel):
    code: str
    kind: str


class ErrorResponse(BaseModel):
    error: ErrorDetail


def _error_response(request: Request, code: str, kind: str, status_code: int) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    body: dict[str, Any] = {"error": {"code": code, "kind": kind}}
    if request_id:
        body["request_id"] = request_id
    return JSONResponse(status_code=status_code, content=body)


def create_app(
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
    adapter: LlmAdapter | None = None,
    ner: NerDetector | None = None,
    max_body_bytes: int | None = None,
) -> FastAPI:
    app = FastAPI(
        title="FHIR 4sure",
        version=__version__,
        description=(
            "HL7 FHIR R4B pseudonymization and eponym-safe privacy proxy "
            "(Reference Architecture — Research Use Only; not a Medical Device)."
        ),
    )
    app.state.policy = policy or DEFAULT_POLICY
    app.state.lexicon = lexicon or get_default_lexicon()
    if keyring is not None:
        app.state.keyring = keyring
    else:
        try:
            app.state.keyring = KeyRing.from_env()
        except RuntimeError:
            app.state.keyring = None
    app.state.adapter = adapter if adapter is not None else load_adapter_from_env()
    app.state.ner = ner if ner is not None else load_ner_from_env()
    app.state.max_body_bytes = (
        max_body_bytes
        if max_body_bytes is not None
        else int(os.environ.get("FHIR4SURE_MAX_BODY_BYTES", "1048576"))
    )

    registry = CollectorRegistry()
    app.state.registry = registry
    app.state.requests_total = Counter(
        "fhir4sure_requests_total",
        "Proxy requests by bounded outcome.",
        ["outcome"],
        registry=registry,
    )
    app.state.spans_total = Counter(
        "fhir4sure_spans_total",
        "Decided spans by bounded role.",
        ["role"],
        registry=registry,
    )
    app.state.duration_seconds = Histogram(
        "fhir4sure_processing_seconds",
        "Request processing time in seconds.",
        registry=registry,
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next: Any) -> Any:
        request.state.request_id = str(uuid.uuid4())
        started = time.perf_counter()
        content_length = request.headers.get("content-length")
        if content_length is not None:
            with suppress(ValueError):
                if int(content_length) > app.state.max_body_bytes:
                    return _error_response(
                        request,
                        BlockCode.BLOCK_POLICY_VIOLATION.value,
                        ErrorKind.PAYLOAD_TOO_LARGE.value,
                        413,
                    )
        chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > app.state.max_body_bytes:
                return _error_response(
                    request,
                    BlockCode.BLOCK_POLICY_VIOLATION.value,
                    ErrorKind.PAYLOAD_TOO_LARGE.value,
                    413,
                )
            chunks.append(chunk)
        request._body = b"".join(chunks)
        response = await call_next(request)
        elapsed = time.perf_counter() - started
        with suppress(Exception):
            app.state.duration_seconds.observe(elapsed)
        response.headers["X-Request-ID"] = request.state.request_id
        log_event(
            _LOGGER,
            "http_request",
            request_id=request.state.request_id,
            method=request.method,
            status=response.status_code,
            duration_ms=round(elapsed * 1000, 2),
        )
        return response

    @app.exception_handler(Fhir4SureError)
    async def fhir4sure_error_handler(request: Request, exc: Fhir4SureError) -> JSONResponse:
        return _error_response(request, exc.code.value, exc.kind.value, 422)

    @app.exception_handler(SealedContextError)
    async def sealed_context_error_handler(
        request: Request, exc: SealedContextError
    ) -> JSONResponse:
        return _error_response(request, exc.code.value, exc.kind.value, 422)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _error_response(
            request,
            BlockCode.BLOCK_POLICY_VIOLATION.value,
            ErrorKind.INVALID_REQUEST.value,
            422,
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        log_event(
            _LOGGER,
            "unhandled_error",
            request_id=getattr(request.state, "request_id", None),
            kind=ErrorKind.UNHANDLED.value,
        )
        return _error_response(
            request,
            "INTERNAL_ERROR",
            ErrorKind.UNHANDLED.value,
            500,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> Response:
        ready = app.state.lexicon is not None and app.state.keyring is not None
        if not ready:
            return JSONResponse(
                status_code=503,
                content={"status": "not_ready", "kind": ErrorKind.NOT_READY.value},
            )
        return JSONResponse(status_code=200, content={"status": "ready"})

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(app.state.registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/v1/pseudonymize", response_model=PseudonymizeResponse)
    def pseudonymize_endpoint(
        request: Request, body: PseudonymizeRequest
    ) -> PseudonymizeResponse | JSONResponse:
        if app.state.keyring is None:
            return _error_response(
                request,
                BlockCode.BLOCK_POLICY_VIOLATION.value,
                ErrorKind.NOT_READY.value,
                503,
            )
        active_policy = body.policy(app.state.policy)
        result = pseudonymize(
            payload=body.payload,
            text=body.text,
            metadata=body.metadata,
            language=body.language,
            policy=active_policy,
            lexicon=app.state.lexicon,
            keyring=app.state.keyring,
            ner=app.state.ner,
            request_id=request.state.request_id,
            ttl_seconds=body.context_ttl_seconds,
        )
        if result.blocked:
            app.state.requests_total.labels(outcome="blocked").inc()
            return _error_response(
                request,
                (result.block_code or BlockCode.BLOCK_CONFLICT).value,
                (result.block_kind or ErrorKind.AMBIGUOUS_EPONYM_COLLISION).value,
                422,
            )
        app.state.requests_total.labels(outcome="pseudonymized").inc()
        _observe_spans(app, result)
        return PseudonymizeResponse(
            request_id=result.request_id,
            outcome=result.outcome,
            payload=result.payload,
            text=result.text,
            sealed_context=result.sealed_context,
            manifest=result.manifest,
        )

    @app.post("/v1/rehydrate", response_model=RehydrateResponse)
    def rehydrate_endpoint(
        request: Request, body: RehydrateRequest
    ) -> RehydrateResponse | JSONResponse:
        if app.state.keyring is None:
            return _error_response(
                request,
                BlockCode.BLOCK_POLICY_VIOLATION.value,
                ErrorKind.NOT_READY.value,
                503,
            )
        result = rehydrate(
            body.sealed_context,
            text=body.text,
            payload=body.payload,
            keyring=app.state.keyring,
        )
        app.state.requests_total.labels(outcome="rehydrated").inc()
        return RehydrateResponse(
            request_id=result.request_id,
            text=result.text,
            payload=result.payload,
            rehydrated_count=result.rehydrated_count,
            date_restored_count=result.date_restored_count,
            unknown_placeholders=result.unknown_placeholders,
        )

    @app.post("/v1/proxy/forward", response_model=ForwardResponse)
    def forward_endpoint(request: Request, body: ForwardRequest) -> ForwardResponse | JSONResponse:
        if app.state.keyring is None:
            return _error_response(
                request,
                BlockCode.BLOCK_POLICY_VIOLATION.value,
                ErrorKind.NOT_READY.value,
                503,
            )
        if app.state.adapter is None:
            return _error_response(
                request,
                BlockCode.BLOCK_UNSUPPORTED_CONTENT.value,
                "no_adapter",
                503,
            )
        active_policy = body.policy(app.state.policy)
        result = forward(
            adapter=app.state.adapter,
            payload=body.payload,
            text=body.text,
            metadata=body.metadata,
            language=body.language,
            policy=active_policy,
            lexicon=app.state.lexicon,
            keyring=app.state.keyring,
            ner=app.state.ner,
            request_id=request.state.request_id,
            rehydrate_response=body.rehydrate_response,
        )
        if result.outcome == "blocked":
            app.state.requests_total.labels(outcome="blocked").inc()
            return _error_response(
                request,
                (result.block_code or BlockCode.BLOCK_CONFLICT).value,
                (result.block_kind or ErrorKind.AMBIGUOUS_EPONYM_COLLISION).value,
                422,
            )
        app.state.requests_total.labels(outcome="forwarded").inc()
        return ForwardResponse(
            request_id=result.request_id,
            outcome=result.outcome,
            response=result.response,
            pseudonymized_text=result.pseudonymized_text,
            manifest=result.manifest,
        )

    return app


def _observe_spans(app: FastAPI, result: Any) -> None:
    counts = {"PII": 0, "CLINICAL_EPONYM": 0, "AMBIGUOUS": 0}
    for decision in result.decisions:
        if decision.role.value in counts:
            counts[decision.role.value] += 1
    for role, value in counts.items():
        if value:
            app.state.spans_total.labels(role=role).inc(value)


app = create_app()
