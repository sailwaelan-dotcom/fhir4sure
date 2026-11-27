"""Runtime privacy proxy SDK and zero-PII provenance manifests.

Two production integration modes (ADR-0003):

* Mode A — ``forward``: pseudonymize in RAM, call a pluggable LLM adapter,
  optionally rehydrate in the same call, purge the mapping afterwards.
* Mode B — ``pseudonymize`` -> ``rehydrate``: return an AES-256-GCM
  ``sealed_context`` to the caller, allowing stateless multi-pod workflows.

No database, Redis or disk cache is used anywhere in this module.
"""

from __future__ import annotations

import json
import os
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Protocol

from fhir4sure import __version__
from fhir4sure.crypto import (
    FieldAudit,
    KeyRing,
    PseudonymizationSession,
    SealedContext,
    open_sealed_context,
    rehydrate_payload,
    rehydrate_text,
    seal_session,
)
from fhir4sure.errors import (
    BlockCode,
    ErrorKind,
    Fhir4SureError,
)
from fhir4sure.fhir_processor import FhirProcessor, rehydrate_fhir_payload
from fhir4sure.lexicon.loader import EponymLexicon, load_lexicon
from fhir4sure.logging_utils import get_logger, log_event
from fhir4sure.policy import DEFAULT_POLICY, PrivacyPolicy
from fhir4sure.resolver import SpanDecision

_LOGGER = get_logger("fhir4sure.proxy")
_ENGINE_VERSION = __version__


@lru_cache(maxsize=1)
def get_default_lexicon() -> EponymLexicon:
    overlay = os.environ.get("FHIR4SURE_LEXICON_OVERLAY")
    return load_lexicon(overlay or None)


@lru_cache(maxsize=1)
def get_default_keyring() -> KeyRing:
    return KeyRing.from_env()


class LlmAdapter(Protocol):
    """Pluggable upstream adapter. Implementations must be local or remote."""

    def complete(self, *, payload: dict[str, Any], text: str) -> str | dict[str, Any]: ...


class EchoDevAdapter:
    """Development/smoke adapter that echoes pseudonymized content."""

    name = "echo"

    def complete(self, *, payload: dict[str, Any], text: str) -> str | dict[str, Any]:
        return text if text else payload


class HttpLlmAdapter:
    """Minimal JSON-over-HTTP adapter for external model endpoints."""

    name = "http"

    def __init__(self, url: str, timeout_seconds: float = 30.0) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError("FHIR4SURE_UPSTREAM_URL must be an http(s) URL")
        self.url = url
        self.timeout_seconds = timeout_seconds

    def complete(self, *, payload: dict[str, Any], text: str) -> str | dict[str, Any]:
        body = json.dumps({"payload": payload, "text": text}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return raw
        if isinstance(parsed, dict) and "response" in parsed:
            return parsed["response"]
        return parsed


def load_adapter_from_env(environ: dict[str, str] | None = None) -> LlmAdapter | None:
    """Load an upstream adapter from environment variables, if configured."""

    env = os.environ if environ is None else environ
    kind = env.get("FHIR4SURE_UPSTREAM_ADAPTER", "none").strip().lower()
    if kind in {"", "none", "null"}:
        return None
    if kind == "echo":
        mode = env.get("FHIR4SURE_ENV", "").strip().lower()
        if mode not in {"dev", "development", "test", "local"} and not os.environ.get(
            "PYTEST_CURRENT_TEST"
        ):
            raise RuntimeError("FHIR4SURE_UPSTREAM_ADAPTER=echo is allowed only in dev/test mode")
        return EchoDevAdapter()
    if kind == "http":
        url = env.get("FHIR4SURE_UPSTREAM_URL", "").strip()
        if not url:
            raise RuntimeError("FHIR4SURE_UPSTREAM_URL is required for http adapter")
        timeout = float(env.get("FHIR4SURE_UPSTREAM_TIMEOUT_SECONDS", "30"))
        return HttpLlmAdapter(url=url, timeout_seconds=timeout)
    raise ValueError(f"unsupported FHIR4SURE_UPSTREAM_ADAPTER: {kind}")


@dataclass
class PseudonymizeResult:
    request_id: str
    outcome: str
    payload: dict[str, Any] | None
    text: str | None
    sealed_context: str | None
    manifest: dict[str, Any]
    block_code: BlockCode | None = None
    block_kind: ErrorKind | None = None
    session: PseudonymizationSession | None = None
    audits: list[FieldAudit] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.outcome == "blocked"

    @property
    def decisions(self) -> list[SpanDecision]:
        return [decision for audit in self.audits for decision in audit.decisions]


@dataclass
class RehydrateResult:
    request_id: str
    text: str | None
    payload: dict[str, Any] | None
    rehydrated_count: int
    date_restored_count: int
    unknown_placeholders: list[str]


@dataclass
class ForwardResult:
    request_id: str
    outcome: str
    response: str | dict[str, Any] | None
    pseudonymized_text: str | None
    manifest: dict[str, Any]
    block_code: BlockCode | None = None
    block_kind: ErrorKind | None = None


def _manifest(
    *,
    request_id: str,
    policy: PrivacyPolicy,
    lexicon: EponymLexicon,
    session: PseudonymizationSession,
    ner_backend: str,
    decision: str,
    block_code: BlockCode | None = None,
    block_kind: ErrorKind | None = None,
) -> dict[str, Any]:
    spans: list[dict[str, Any]] = []
    for audit in session.audits:
        for span in audit.decisions:
            spans.append(
                {
                    "field": audit.path,
                    "role": span.role.value,
                    "kind": span.kind,
                    "start": span.start,
                    "end": span.end,
                    "source": span.source,
                    "confidence": round(span.confidence, 3),
                }
            )
    return {
        "request_id": request_id,
        "timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "lexicon_version": lexicon.version,
        "lexicon_sha256": lexicon.sha256,
        "engine_version": _ENGINE_VERSION,
        "ner_backend": ner_backend,
        "decision": decision,
        "block_code": block_code.value if block_code else None,
        "block_kind": block_kind.value if block_kind else None,
        "counters": dict(session.counters),
        "token_count": session.token_count,
        "date_shift_count": len(session.date_shifts),
        "ambiguous_spans": sum(1 for span in spans if span["role"] == "AMBIGUOUS"),
        "eponym_spans": sum(1 for span in spans if span["role"] == "CLINICAL_EPONYM"),
        "pii_spans": sum(1 for span in spans if span["role"] == "PII"),
        "spans": spans,
    }


def pseudonymize(
    *,
    payload: dict[str, Any] | None = None,
    text: str | None = None,
    metadata: dict[str, Any] | None = None,
    language: str = "fr",
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
    ner: Any | None = None,
    request_id: str | None = None,
    delta_days: int | None = None,
    seal: bool = True,
    ttl_seconds: int | None = None,
) -> PseudonymizeResult:
    """Pseudonymize a native FHIR R4B payload or raw clinical text.

    On a policy conflict, returns a blocked result instead of raising. The
    returned manifest is always kind-only.
    """

    if (payload is None) == (text is None):
        raise Fhir4SureError(BlockCode.BLOCK_POLICY_VIOLATION, ErrorKind.INVALID_REQUEST)
    policy = policy or DEFAULT_POLICY
    lexicon = lexicon or get_default_lexicon()
    keyring = keyring or get_default_keyring()
    request_id = request_id or str(uuid.uuid4())
    delta_secret = keyring.keys.get(keyring.active_kid)
    session = PseudonymizationSession(request_id, policy, delta_days, delta_secret=delta_secret)
    processor = FhirProcessor(lexicon, policy, language, ner)
    ner_backend = getattr(ner, "name", "null")
    try:
        if seal:
            keyring.key_for(keyring.active_kid)
        if payload is not None:
            processed = processor.process_fhir(payload, metadata, session)
            cleaned_text = None
        else:
            processed = processor.process_raw(text or "", metadata, session)
            cleaned_text = processed.text
        sealed = seal_session(session, keyring, ttl_seconds=ttl_seconds) if seal else None
        manifest = _manifest(
            request_id=request_id,
            policy=policy,
            lexicon=lexicon,
            session=session,
            ner_backend=ner_backend,
            decision="pseudonymized",
        )
        log_event(
            _LOGGER,
            "pseudonymize",
            request_id=request_id,
            outcome="pseudonymized",
            count=session.token_count,
        )
        return PseudonymizeResult(
            request_id=request_id,
            outcome="pseudonymized",
            payload=processed.payload,
            text=cleaned_text,
            sealed_context=sealed,
            manifest=manifest,
            session=session,
            audits=list(session.audits),
        )
    except Fhir4SureError as exc:
        manifest = _manifest(
            request_id=request_id,
            policy=policy,
            lexicon=lexicon,
            session=session,
            ner_backend=ner_backend,
            decision="blocked",
            block_code=exc.code,
            block_kind=exc.kind,
        )
        log_event(
            _LOGGER,
            "pseudonymize",
            request_id=request_id,
            outcome="blocked",
            code=exc.code.value,
            count=session.token_count,
        )
        return PseudonymizeResult(
            request_id=request_id,
            outcome="blocked",
            payload=None,
            text=None,
            sealed_context=None,
            manifest=manifest,
            block_code=exc.code,
            block_kind=exc.kind,
            session=session,
            audits=list(session.audits),
        )


def rehydrate(
    sealed_context: str,
    *,
    text: str | None = None,
    payload: dict[str, Any] | None = None,
    keyring: KeyRing | None = None,
    now: float | None = None,
) -> RehydrateResult:
    """Rehydrate exact minted tokens and shifted dates from a sealed context."""

    if text is None and payload is None:
        raise Fhir4SureError(BlockCode.BLOCK_POLICY_VIOLATION, ErrorKind.INVALID_REQUEST)
    keyring = keyring or get_default_keyring()
    context = open_sealed_context(sealed_context, keyring, now=now)
    output_text: str | None = None
    output_payload: dict[str, Any] | None = None
    rehydrated = 0
    dates_restored = 0
    unknown: list[str] = []
    if text is not None:
        result = rehydrate_text(text, context.mapping, context.date_shifts)
        output_text = result.text
        rehydrated += result.rehydrated_count
        dates_restored += result.date_restored_count
        unknown.extend(result.unknown_placeholders)
    if payload is not None:
        result_payload, payload_rehydrated, payload_dates, payload_unknown = rehydrate_fhir_payload(
            payload,
            context.mapping,
            context.date_shifts,
            structured_restorations=context.structured_restorations,
        )
        output_payload = result_payload
        rehydrated += payload_rehydrated
        dates_restored += payload_dates
        unknown.extend(payload_unknown)
    return RehydrateResult(
        request_id=context.request_id,
        text=output_text,
        payload=output_payload,
        rehydrated_count=rehydrated,
        date_restored_count=dates_restored,
        unknown_placeholders=sorted(set(unknown)),
    )


def forward(
    *,
    adapter: LlmAdapter,
    payload: dict[str, Any] | None = None,
    text: str | None = None,
    metadata: dict[str, Any] | None = None,
    language: str = "fr",
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
    ner: Any | None = None,
    request_id: str | None = None,
    delta_days: int | None = None,
    rehydrate_response: bool = True,
) -> ForwardResult:
    """Single-flight pass-through: pseudonymize, call adapter, rehydrate, purge."""

    result = pseudonymize(
        payload=payload,
        text=text,
        metadata=metadata,
        language=language,
        policy=policy,
        lexicon=lexicon,
        keyring=keyring,
        ner=ner,
        request_id=request_id,
        delta_days=delta_days,
        seal=False,
    )
    if result.blocked:
        return ForwardResult(
            request_id=result.request_id,
            outcome="blocked",
            response=None,
            pseudonymized_text=None,
            manifest=result.manifest,
            block_code=result.block_code,
            block_kind=result.block_kind,
        )
    try:
        if hasattr(adapter, "complete"):
            response = adapter.complete(payload=result.payload or {}, text=result.text or "")
        else:  # pragma: no cover - convenience for callables
            response = adapter(payload=result.payload or {}, text=result.text or "")  # type: ignore[operator]
        if rehydrate_response and result.session is not None:
            mapping = result.session.mapping_dict()
            shifts = tuple(result.session.date_shifts)
            if isinstance(response, str):
                response = rehydrate_text(response, mapping, shifts).text
            elif isinstance(response, dict):
                if response.get("resourceType") or "entry" in response:
                    response, _, _, _ = rehydrate_fhir_payload(
                        response,
                        mapping,
                        shifts,
                        structured_restorations=result.session.structured_restorations,
                    )
                else:
                    response, _ = rehydrate_payload(response, mapping, shifts)
        return ForwardResult(
            request_id=result.request_id,
            outcome="pseudonymized",
            response=response,
            pseudonymized_text=result.text,
            manifest=result.manifest,
        )
    finally:
        if result.session is not None:
            result.session.purge()


__all__ = [
    "EchoDevAdapter",
    "ForwardResult",
    "HttpLlmAdapter",
    "LlmAdapter",
    "PseudonymizeResult",
    "RehydrateResult",
    "SealedContext",
    "forward",
    "get_default_keyring",
    "get_default_lexicon",
    "load_adapter_from_env",
    "pseudonymize",
    "rehydrate",
]
