"""Interactive RUO Playground for FHIR 4sure (FastAPI + static editorial UI)."""

from __future__ import annotations

import hashlib
import math
import os
import pathlib
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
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


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        parts = [part.strip() for part in xff.split(",") if part.strip()]
        if parts:
            return parts[-1]
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


class _SlidingWindowRateLimiter:
    """Thread-safe, bounded-memory sliding-window rate limiter with hashed IP keys."""

    def __init__(
        self,
        *,
        per_ip_limit: int,
        global_limit: int,
        window_seconds: int,
        max_tracked_ips: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.per_ip_limit = per_ip_limit
        self.global_limit = global_limit
        self.window_seconds = max(1, window_seconds)
        self.max_tracked_ips = max(1, max_tracked_ips)
        self._clock = clock
        self._key = secrets.token_bytes(16)
        self._lock = threading.Lock()
        self._global: deque[float] = deque()
        self._per_ip: dict[str, deque[float]] = {}

    def _hash_ip(self, client_ip: str) -> str:
        return hashlib.blake2b(
            client_ip.encode("utf-8"),
            digest_size=16,
            key=self._key,
        ).hexdigest()

    def _evict_expired(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _prune_ip_buckets(self, cutoff: float) -> None:
        expired_keys: list[str] = []
        for key, bucket in self._per_ip.items():
            self._evict_expired(bucket, cutoff)
            if not bucket:
                expired_keys.append(key)
        for key in expired_keys:
            del self._per_ip[key]

    def check(self, client_ip: str) -> tuple[bool, int, int]:
        now = self._clock()
        cutoff = now - self.window_seconds
        ip_key = self._hash_ip(client_ip)

        with self._lock:
            self._evict_expired(self._global, cutoff)

            if len(self._per_ip) >= self.max_tracked_ips and ip_key not in self._per_ip:
                self._prune_ip_buckets(cutoff)
                while len(self._per_ip) >= self.max_tracked_ips:
                    oldest_key = next(iter(self._per_ip))
                    del self._per_ip[oldest_key]

            ip_bucket = self._per_ip.pop(ip_key, None)
            if ip_bucket is None:
                ip_bucket = deque()
            else:
                self._evict_expired(ip_bucket, cutoff)
            self._per_ip[ip_key] = ip_bucket

            if self.per_ip_limit > 0 and len(ip_bucket) >= self.per_ip_limit:
                retry_after = max(1, math.ceil((ip_bucket[0] + self.window_seconds) - now))
                return False, 0, retry_after

            if self.global_limit > 0 and len(self._global) >= self.global_limit:
                retry_after = max(1, math.ceil((self._global[0] + self.window_seconds) - now))
                return False, 0, retry_after

            ip_bucket.append(now)
            self._global.append(now)

            candidates: list[int] = []
            if self.per_ip_limit > 0:
                candidates.append(self.per_ip_limit - len(ip_bucket))
            if self.global_limit > 0:
                candidates.append(self.global_limit - len(self._global))
            remaining = max(0, min(candidates)) if candidates else 0
            return True, remaining, 0


def create_demo_app(
    *,
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
    adapter: LlmAdapter | None = None,
    ner: NerDetector | None = None,
    max_body_bytes: int | None = None,
    rate_limit_per_ip: int | None = None,
    rate_limit_global: int | None = None,
    rate_limit_window_seconds: int | None = None,
) -> FastAPI:
    """Create the interactive RUO playground FastAPI app.

    Uses ``FHIR4SURE_AEAD_KEYS`` when configured in the environment so
    multi-worker deployments share AEAD keys, falling back to an ephemeral
    in-memory keyring for zero-config local/demo execution. Local NER is wired
    via ``load_ner_from_env()`` inside :func:`fhir4sure.api.create_app` unless
    explicitly injected.
    """

    resolved_max_body_bytes = (
        max_body_bytes
        if max_body_bytes is not None
        else _env_int("FHIR4SURE_DEMO_MAX_BODY_BYTES", 65536, minimum=1)
    )
    resolved_per_ip = (
        rate_limit_per_ip
        if rate_limit_per_ip is not None
        else _env_int("FHIR4SURE_DEMO_RATE_LIMIT_PER_IP", 30, minimum=0)
    )
    resolved_global = (
        rate_limit_global
        if rate_limit_global is not None
        else _env_int("FHIR4SURE_DEMO_RATE_LIMIT_GLOBAL", 120, minimum=0)
    )
    resolved_window = (
        rate_limit_window_seconds
        if rate_limit_window_seconds is not None
        else _env_int("FHIR4SURE_DEMO_RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1)
    )
    rate_limit_enabled = resolved_per_ip > 0 or resolved_global > 0
    if resolved_per_ip > 0 and resolved_global > 0:
        effective_limit = min(resolved_per_ip, resolved_global)
    else:
        effective_limit = max(resolved_per_ip, resolved_global)
    limiter = (
        _SlidingWindowRateLimiter(
            per_ip_limit=resolved_per_ip,
            global_limit=resolved_global,
            window_seconds=resolved_window,
        )
        if rate_limit_enabled
        else None
    )

    resolved_keyring = keyring if keyring is not None else KeyRing.from_env(allow_ephemeral=True)
    demo_app = create_app(
        policy=policy,
        lexicon=lexicon,
        keyring=resolved_keyring,
        adapter=adapter,
        ner=ner,
        max_body_bytes=resolved_max_body_bytes,
    )

    @demo_app.middleware("http")
    async def demo_rate_limit(request: Request, call_next: Any) -> Any:
        if limiter is not None and request.url.path.startswith("/v1/"):
            allowed, remaining, retry_after = limiter.check(_client_ip(request))
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "RATE_LIMITED",
                            "kind": "rate_limit_exceeded",
                        }
                    },
                    headers={
                        **_SECURITY_HEADERS,
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(effective_limit),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Window": str(resolved_window),
                    },
                )
            response = await call_next(request)
            response.headers["X-RateLimit-Limit"] = str(effective_limit)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
            response.headers["X-RateLimit-Window"] = str(resolved_window)
            return response
        return await call_next(request)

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
            "rate_limit": {
                "enabled": rate_limit_enabled,
                "per_ip_per_window": resolved_per_ip,
                "global_per_window": resolved_global,
                "window_seconds": resolved_window,
                "max_body_bytes": resolved_max_body_bytes,
            },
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
