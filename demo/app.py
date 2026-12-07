"""Interactive RUO Playground for FHIR 4sure (FastAPI + static editorial UI)."""

from __future__ import annotations

import pathlib

from fastapi.responses import HTMLResponse

from fhir4sure.api import create_app
from fhir4sure.crypto import KeyRing

_DEMO_DIR = pathlib.Path(__file__).resolve().parent
_INDEX_HTML = (_DEMO_DIR / "index.html").read_text(encoding="utf-8")

app = create_app(keyring=KeyRing.ephemeral())


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def playground_home() -> HTMLResponse:
    return HTMLResponse(
        content=_INDEX_HTML,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                "default-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; "
                "frame-ancestors 'self' https://huggingface.co https://*.hf.space"
            ),
        },
    )
