"""Interactive RUO Playground for FHIR 4sure (FastAPI + static editorial UI)."""

from __future__ import annotations

import pathlib
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from fhir4sure import __version__
from fhir4sure.api import create_app
from fhir4sure.crypto import KeyRing
from fhir4sure.detectors.ner import NerDetector
from fhir4sure.lexicon.loader import EponymLexicon
from fhir4sure.policy import PrivacyPolicy
from fhir4sure.proxy import LlmAdapter

_DEMO_DIR = pathlib.Path(__file__).resolve().parent
_INDEX_HTML = (_DEMO_DIR / "index.html").read_text(encoding="utf-8")

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

_HOME_CSP = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "object-src 'none'; "
    "frame-ancestors 'self' https://huggingface.co https://*.hf.space"
)


def _ner_backend_name(app_instance: FastAPI) -> str:
    raw_name = getattr(getattr(app_instance.state, "ner", None), "name", "null")
    cleaned = str(raw_name or "null").strip()
    return cleaned or "null"


def create_demo_app(
    *,
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
    adapter: LlmAdapter | None = None,
    ner: NerDetector | None = None,
    max_body_bytes: int | None = None,
) -> FastAPI:
    """Create the interactive RUO playground FastAPI app.

    Uses ``FHIR4SURE_AEAD_KEYS`` when configured in the environment so
    multi-worker deployments share AEAD keys, falling back to an ephemeral
    in-memory keyring for zero-config local/demo execution. Local NER is wired
    via ``load_ner_from_env()`` inside :func:`fhir4sure.api.create_app` unless
    explicitly injected.
    """

    resolved_keyring = keyring if keyring is not None else KeyRing.from_env(allow_ephemeral=True)
    demo_app = create_app(
        policy=policy,
        lexicon=lexicon,
        keyring=resolved_keyring,
        adapter=adapter,
        ner=ner,
        max_body_bytes=max_body_bytes,
    )

    @demo_app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def playground_home() -> HTMLResponse:
        ner_backend = _ner_backend_name(demo_app)
        return HTMLResponse(
            content=_INDEX_HTML,
            headers={
                **_SECURITY_HEADERS,
                "Content-Security-Policy": _HOME_CSP,
                "X-FHIR4SURE-NER-Backend": ner_backend,
            },
        )

    @demo_app.get("/demo/status", include_in_schema=False)
    def playground_status() -> JSONResponse:
        ner_backend = _ner_backend_name(demo_app)
        raw_models = getattr(demo_app.state.ner, "models", None)
        ner_models = (
            {str(lang): str(model) for lang, model in raw_models.items()}
            if isinstance(raw_models, dict)
            else {}
        )
        payload: dict[str, Any] = {
            "engine_version": __version__,
            "ner_backend": ner_backend,
            "ner_active": ner_backend.lower() not in {"", "null", "none"},
            "ner_models": ner_models,
            "lexicon_version": demo_app.state.lexicon.version,
            "ruo": True,
        }
        return JSONResponse(
            content=payload,
            headers={
                **_SECURITY_HEADERS,
                "X-FHIR4SURE-NER-Backend": ner_backend,
            },
        )

    return demo_app


app = create_demo_app()
