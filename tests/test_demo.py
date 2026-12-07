from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import re
from types import ModuleType

import pytest
from fastapi.testclient import TestClient

from fhir4sure import __version__
from fhir4sure.detectors.base import Kind, Role, SpanCandidate

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_DEMO_APP_PATH = _REPO_ROOT / "demo" / "app.py"
_INDEX_HTML_PATH = _REPO_ROOT / "demo" / "index.html"
_INDEX_HTML = _INDEX_HTML_PATH.read_text(encoding="utf-8")

_CUSHING_META = {
    "patient": {
        "resourceType": "Patient",
        "name": [{"given": ["Jean"], "family": "Cushing"}],
    }
}


def _load_demo_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fhir4sure_demo_app", _DEMO_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_DEMO_MODULE = _load_demo_module()
create_demo_app = _DEMO_MODULE.create_demo_app


class _StubFitzpatrickNer:
    name = "stub_ner"
    models = {"fr": "fr_core_news_sm", "en": "en_core_web_sm"}

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        needle = "Antoine fitzpatrick"
        start = text.find(needle)
        if start < 0:
            return []
        return [
            SpanCandidate(
                start=start,
                end=start + len(needle),
                role=Role.PII,
                kind=Kind.PATIENT.value,
                value=needle,
                source="stub_ner",
                confidence=0.91,
            )
        ]


def test_module_level_asgi_app_boots_and_serves_home() -> None:
    client = TestClient(_DEMO_MODULE.app)
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json() == {"status": "ready"}
    assert client.get("/").status_code == 200
    assert client.get("/demo/status").status_code == 200


def test_playground_home_headers_and_markup() -> None:
    client = TestClient(create_demo_app())
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["X-FHIR4SURE-NER-Backend"] == "null"

    csp = resp.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'none'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'self'" in csp

    body = resp.text
    assert "Research Use Only (RUO" in body
    assert 'id="nerBadge"' in body
    assert 'id="clearMetadataBtn"' in body
    assert 'id="noticeBox"' in body
    assert 'id="spanTableBody"' in body
    assert 'id="sealedScopeTag"' in body


def test_playground_routes_excluded_from_openapi_schema() -> None:
    client = TestClient(create_demo_app())
    schema = client.get("/openapi.json").json()
    assert "/" not in schema["paths"]
    assert "/demo/status" not in schema["paths"]
    assert "/v1/pseudonymize" in schema["paths"]
    assert "/v1/rehydrate" in schema["paths"]


def test_demo_status_default_and_custom_ner() -> None:
    default_client = TestClient(create_demo_app())
    resp = default_client.get("/demo/status")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-FHIR4SURE-NER-Backend"] == "null"
    data = resp.json()
    assert data["engine_version"] == __version__
    assert data["ner_backend"] == "null"
    assert data["ner_active"] is False
    assert data["ner_models"] == {}
    assert data["ruo"] is True
    assert isinstance(data["lexicon_version"], str) and data["lexicon_version"]

    ner_client = TestClient(create_demo_app(ner=_StubFitzpatrickNer()))
    ner_resp = ner_client.get("/demo/status")
    assert ner_resp.status_code == 200
    assert ner_resp.headers["X-FHIR4SURE-NER-Backend"] == "stub_ner"
    ner_data = ner_resp.json()
    assert ner_data["ner_backend"] == "stub_ner"
    assert ner_data["ner_active"] is True
    assert ner_data["ner_models"] == {"fr": "fr_core_news_sm", "en": "en_core_web_sm"}

    home_resp = ner_client.get("/")
    assert home_resp.headers["X-FHIR4SURE-NER-Backend"] == "stub_ner"


def test_demo_keyring_uses_env_for_multi_worker_rehydration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key_b64 = base64.b64encode(b"0" * 32).decode("ascii")
    monkeypatch.setenv("FHIR4SURE_AEAD_KEYS", json.dumps({"demo-k1": key_b64}))
    monkeypatch.setenv("FHIR4SURE_AEAD_ACTIVE_KID", "demo-k1")

    worker_a = TestClient(create_demo_app())
    worker_b = TestClient(create_demo_app())

    original = "M. Cushing présente un syndrome de Cushing."
    pseudo = worker_a.post(
        "/v1/pseudonymize",
        json={"text": original, "metadata": _CUSHING_META, "language": "fr"},
    )
    assert pseudo.status_code == 200
    body = pseudo.json()
    assert body["sealed_context"].startswith("f4s1.demo-k1.")

    rehydrated = worker_b.post(
        "/v1/rehydrate",
        json={"sealed_context": body["sealed_context"], "text": body["text"]},
    )
    assert rehydrated.status_code == 200
    assert rehydrated.json()["text"] == original
    assert rehydrated.json()["rehydrated_count"] >= 1


def test_demo_ephemeral_keyring_fallback_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("FHIR4SURE_AEAD_KEYS", raising=False)
    monkeypatch.delenv("FHIR4SURE_AEAD_ACTIVE_KID", raising=False)
    client = TestClient(create_demo_app())
    assert client.get("/readyz").status_code == 200


def test_all_four_presets_end_to_end() -> None:
    client = TestClient(create_demo_app())

    # Preset 1: Eponym collision
    p1_text = (
        "Jean Cushing vu en consultation par Dr. House.\n"
        "M. Cushing présente un syndrome de Cushing. TA 12/8, Score de Glasgow 14/15."
    )
    r1 = client.post(
        "/v1/pseudonymize",
        json={
            "text": p1_text,
            "metadata": _CUSHING_META,
            "language": "fr",
            "profile": "eu_gdpr_minimization",
            "ambiguity_mode": "BLOCK_CONFLICT",
        },
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert "syndrome de Cushing" in d1["text"]
    assert "TA 12/8" in d1["text"]
    assert "Score de Glasgow 14/15" in d1["text"]
    assert "Jean Cushing" not in d1["text"]
    assert "Dr. House" not in d1["text"]
    raw_pii = [
        s for s in d1["manifest"]["spans"] if s["field"] == "raw.text" and s["role"] == "PII"
    ]
    meta_pii = [
        s for s in d1["manifest"]["spans"] if s["field"] != "raw.text" and s["role"] == "PII"
    ]
    assert len(raw_pii) >= 3
    assert len(meta_pii) == 1
    reh1 = client.post(
        "/v1/rehydrate",
        json={"sealed_context": d1["sealed_context"], "text": d1["text"]},
    )
    assert reh1.status_code == 200
    reh1_data = reh1.json()
    assert reh1_data["rehydrated_count"] >= 3
    assert "Jean Cushing" in reh1_data["text"]
    assert "Dr. House" in reh1_data["text"]
    assert "[PATIENT_1]" not in reh1_data["text"]
    assert "[PRACTITIONER_1]" not in reh1_data["text"]

    # Preset 2: Ambiguous collision -> 422 BLOCK_CONFLICT & opt-in MASK_AMBIGUOUS
    r2 = client.post(
        "/v1/pseudonymize",
        json={
            "text": "Cushing stable à 3 mois.",
            "metadata": _CUSHING_META,
            "language": "fr",
            "ambiguity_mode": "BLOCK_CONFLICT",
        },
    )
    assert r2.status_code == 422
    assert r2.json()["error"]["code"] == "BLOCK_CONFLICT"
    assert "Cushing" not in r2.text
    assert "Jean" not in r2.text

    r2_mask = client.post(
        "/v1/pseudonymize",
        json={
            "text": "Cushing stable à 3 mois.",
            "metadata": _CUSHING_META,
            "language": "fr",
            "ambiguity_mode": "MASK_AMBIGUOUS",
        },
    )
    assert r2_mask.status_code == 200
    assert "[REDACTED_AMBIGUOUS]" in r2_mask.json()["text"]

    # Preset 3: EU GDPR Age 90+ & NISS
    r3 = client.post(
        "/v1/pseudonymize",
        json={
            "text": (
                "Patient né le 04/05/1930, âgé de 96 ans. Apport 1900 kcal/j. NISS 85.03.12-000.88."
            ),
            "metadata": {
                "patient": {
                    "resourceType": "Patient",
                    "name": [{"given": ["Marie"], "family": "Dupont"}],
                    "birthDate": "1930-05-04",
                }
            },
            "language": "fr",
            "profile": "eu_gdpr_minimization",
        },
    )
    assert r3.status_code == 200
    d3 = r3.json()
    assert "1900 kcal/j" in d3["text"]
    assert "85.03.12-000.88" not in d3["text"]
    raw_pii_3 = [
        s for s in d3["manifest"]["spans"] if s["field"] == "raw.text" and s["role"] == "PII"
    ]
    meta_pii_3 = [
        s for s in d3["manifest"]["spans"] if s["field"] != "raw.text" and s["role"] == "PII"
    ]
    assert len(raw_pii_3) == 1
    assert len(meta_pii_3) >= 2
    reh3 = client.post(
        "/v1/rehydrate",
        json={"sealed_context": d3["sealed_context"], "text": d3["text"]},
    )
    assert reh3.status_code == 200
    assert "85.03.12-000.88" in reh3.json()["text"]
    assert reh3.json()["rehydrated_count"] == 1

    # Preset 4: HL7 FHIR R4B Bundle (XHTML)
    p4_bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "p1",
                    "name": [{"given": ["Jean"], "family": "Cushing"}],
                    "birthDate": "1932-05-04",
                    "identifier": [
                        {"system": "https://www.ibz.rrn.fgov.be", "value": "85.03.12-000.88"}
                    ],
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "o1",
                    "status": "final",
                    "code": {"text": "Clinical note"},
                    "subject": {"reference": "Patient/p1"},
                    "text": {
                        "status": "generated",
                        "div": (
                            '<div xmlns="http://www.w3.org/1999/xhtml">'
                            "Patient Jean Cushing, NISS 85.03.12-000.88, TA 12/8, "
                            "syndrome de Cushing.</div>"
                        ),
                    },
                }
            },
        ],
    }
    r4 = client.post(
        "/v1/pseudonymize",
        json={"payload": p4_bundle, "language": "fr", "profile": "eu_gdpr_minimization"},
    )
    assert r4.status_code == 200
    d4 = r4.json()
    obs_div = d4["payload"]["entry"][1]["resource"]["text"]["div"]
    assert "Jean Cushing" not in obs_div
    assert "85.03.12-000.88" not in obs_div
    assert "syndrome de Cushing" in obs_div
    assert "TA 12/8" in obs_div
    assert "birthDate" not in d4["payload"]["entry"][0]["resource"]

    reh4 = client.post(
        "/v1/rehydrate",
        json={"sealed_context": d4["sealed_context"], "payload": d4["payload"]},
    )
    assert reh4.status_code == 200
    assert reh4.json()["rehydrated_count"] >= 3
    assert reh4.json()["date_restored_count"] >= 1
    assert reh4.json()["payload"]["entry"][0]["resource"]["birthDate"] == "1932-05-04"

    # Zero-PII check across /demo/status and /metrics after all 4 presets.
    status_text = client.get("/demo/status").text
    metrics_text = client.get("/metrics").text
    for leaked in ("Jean", "Cushing", "Dupont", "House", "85.03.12-000.88"):
        assert leaked not in status_text
        assert leaked not in metrics_text


def test_qa_unanchored_text_provenance_null_vs_active_ner() -> None:
    text = "Antoine fitzpatrick est Fitzpatrick VI"

    # With NullNerDetector + stale Jean Cushing metadata:
    # raw.text has 0 PII spans while metadata has 1 PII span.
    null_client = TestClient(create_demo_app())
    resp_null = null_client.post(
        "/v1/pseudonymize",
        json={"text": text, "metadata": _CUSHING_META, "language": "fr"},
    )
    assert resp_null.status_code == 200
    manifest_null = resp_null.json()["manifest"]
    assert manifest_null["ner_backend"] == "null"
    raw_pii_null = [
        s for s in manifest_null["spans"] if s["field"] == "raw.text" and s["role"] == "PII"
    ]
    meta_pii_null = [
        s for s in manifest_null["spans"] if s["field"] != "raw.text" and s["role"] == "PII"
    ]
    assert len(raw_pii_null) == 0
    assert len(meta_pii_null) == 1
    assert meta_pii_null[0]["field"].startswith("Bundle.entry[0].resource")

    # With active local NER: raw.text masks Antoine fitzpatrick while preserving Fitzpatrick VI.
    ner_client = TestClient(create_demo_app(ner=_StubFitzpatrickNer()))
    resp_ner = ner_client.post(
        "/v1/pseudonymize",
        json={"text": text, "metadata": _CUSHING_META, "language": "fr"},
    )
    assert resp_ner.status_code == 200
    body_ner = resp_ner.json()
    assert "Antoine fitzpatrick" not in body_ner["text"]
    assert "Fitzpatrick VI" in body_ner["text"]
    assert body_ner["manifest"]["ner_backend"] == "stub_ner"
    raw_pii_ner = [
        s for s in body_ner["manifest"]["spans"] if s["field"] == "raw.text" and s["role"] == "PII"
    ]
    assert len(raw_pii_ner) == 1
    assert raw_pii_ner[0]["source"] == "stub_ner"

    rehydrated = ner_client.post(
        "/v1/rehydrate",
        json={"sealed_context": body_ner["sealed_context"], "text": body_ner["text"]},
    )
    assert rehydrated.status_code == 200
    assert rehydrated.json()["text"] == text
    assert rehydrated.json()["rehydrated_count"] == 1


def test_index_html_security_and_ux_invariants() -> None:
    # Strict zero-XSS DOM invariants: no HTML injection sinks anywhere.
    forbidden_sinks = (
        ".innerHTML",
        ".outerHTML",
        "insertAdjacentHTML",
        "document.write(",
        "eval(",
        "new Function(",
    )
    for sink in forbidden_sinks:
        assert sink not in _INDEX_HTML, f"Forbidden DOM/JS sink found in demo/index.html: {sink}"

    # No external scripts or stylesheets (strict self-contained CSP).
    assert not re.search(r"<script[^>]+src=", _INDEX_HTML, flags=re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", _INDEX_HTML, flags=re.IGNORECASE)

    # No arbitrary 6-key manifest truncation that hid ner_backend / spans.
    assert ".slice(0, 6)" not in _INDEX_HTML

    # Key UX & transparency guards must remain wired.
    for required_token in (
        "analyzeManifest",
        "renderSpanTable",
        "clearActivePreset",
        "clearMetadataBtn",
        "parseResponseBody",
        "AbortController",
        "NO TEXT PII MASKED",
        "Text PII Spans",
        "Metadata PII Spans",
        "NER Backend",
        "/demo/status",
        "RATE_LIMITED",
    ):
        assert required_token in _INDEX_HTML, f"Missing expected UI guard: {required_token}"


def test_demo_rate_limiter_per_ip_and_xff_anti_spoofing() -> None:
    client = TestClient(
        create_demo_app(rate_limit_per_ip=2, rate_limit_global=10, rate_limit_window_seconds=60)
    )
    payload = {"text": "TA 12/8.", "language": "fr"}

    r1 = client.post(
        "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.10"}
    )
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"

    r2 = client.post(
        "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.10"}
    )
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Limit"] == "2"
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.post(
        "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.10"}
    )
    assert r3.status_code == 429
    assert r3.json() == {"error": {"code": "RATE_LIMITED", "kind": "rate_limit_exceeded"}}
    assert int(r3.headers["Retry-After"]) >= 1
    assert r3.headers["X-RateLimit-Remaining"] == "0"
    assert "203.0.113.10" not in r3.text

    other = client.post(
        "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": "198.51.100.7"}
    )
    assert other.status_code == 200

    for path in ("/healthz", "/readyz", "/demo/status", "/"):
        ok = client.get(path, headers={"X-Forwarded-For": "203.0.113.10"})
        assert ok.status_code == 200


def test_demo_rate_limiter_global_cap_and_bounded_memory() -> None:
    client = TestClient(
        create_demo_app(rate_limit_per_ip=5, rate_limit_global=3, rate_limit_window_seconds=60)
    )
    payload = {"text": "TA 12/8.", "language": "fr"}

    for idx in range(3):
        resp = client.post(
            "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": f"198.51.100.{idx + 1}"}
        )
        assert resp.status_code == 200

    blocked = client.post(
        "/v1/pseudonymize", json=payload, headers={"X-Forwarded-For": "198.51.100.99"}
    )
    assert blocked.status_code == 429
    assert blocked.json() == {"error": {"code": "RATE_LIMITED", "kind": "rate_limit_exceeded"}}

    limiter = _DEMO_MODULE._SlidingWindowRateLimiter(
        per_ip_limit=5,
        global_limit=1000,
        window_seconds=60,
        max_tracked_ips=4,
    )
    for idx in range(10):
        allowed, _, _ = limiter.check(f"192.0.2.{idx}")
        assert allowed is True
        assert len(limiter._per_ip) <= 4


def test_demo_default_max_body_bytes_is_64kib_and_status_exposes_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("FHIR4SURE_DEMO_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("FHIR4SURE_DEMO_RATE_LIMIT_PER_IP", raising=False)
    monkeypatch.delenv("FHIR4SURE_DEMO_RATE_LIMIT_GLOBAL", raising=False)
    monkeypatch.delenv("FHIR4SURE_DEMO_RATE_LIMIT_WINDOW_SECONDS", raising=False)

    client = TestClient(create_demo_app())
    status_data = client.get("/demo/status").json()
    assert status_data["rate_limit"] == {
        "enabled": True,
        "per_ip_per_window": 30,
        "global_per_window": 120,
        "window_seconds": 60,
        "max_body_bytes": 65536,
    }

    oversized = client.post("/v1/pseudonymize", json={"text": "A" * 70000, "language": "fr"})
    assert oversized.status_code == 413
    assert oversized.json()["error"]["kind"] == "payload_too_large"
