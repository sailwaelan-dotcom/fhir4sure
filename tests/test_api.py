from __future__ import annotations

import json

from fastapi.testclient import TestClient

from fhir4sure.api import create_app
from fhir4sure.crypto import PseudonymizationSession, seal_session
from fhir4sure.policy import DEFAULT_POLICY

CUSHING_META = {
    "patient": {
        "resourceType": "Patient",
        "name": [{"given": ["Jean"], "family": "Cushing"}],
    }
}


class EchoAdapter:
    name = "echo"

    def complete(self, *, payload: dict, text: str) -> str:
        return text if text else json.dumps(payload)


class BrokenAdapter:
    name = "broken"

    def complete(self, *, payload: dict, text: str) -> str:
        raise RuntimeError("upstream failure containing Jean Cushing")


def _client(lexicon, keyring, adapter=None) -> TestClient:
    app = create_app(lexicon=lexicon, keyring=keyring, adapter=adapter)
    return TestClient(app, raise_server_exceptions=False)


def test_health_and_readiness(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json() == {"status": "ready"}


def test_pseudonymize_then_rehydrate(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    text = "M. Cushing présente un syndrome de Cushing. TA 12/8."
    response = client.post(
        "/v1/pseudonymize",
        json={"text": text, "metadata": CUSHING_META, "language": "fr"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["outcome"] == "pseudonymized"
    assert body["payload"]["resourceType"] == "Bundle"
    assert "[PATIENT_1]" in body["text"]
    assert "syndrome de Cushing" in body["text"]
    assert body["sealed_context"]
    assert response.headers["X-Request-ID"] == body["request_id"]

    restored = client.post(
        "/v1/rehydrate",
        json={"sealed_context": body["sealed_context"], "text": body["text"]},
    )
    assert restored.status_code == 200
    assert restored.json()["text"] == text


def test_block_conflict_response_is_kind_only(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    response = client.post(
        "/v1/pseudonymize",
        json={"text": "Cushing stable à 3 mois.", "metadata": CUSHING_META},
    )
    assert response.status_code == 422
    payload = response.json()
    assert payload["error"]["code"] == "BLOCK_CONFLICT"
    assert "Cushing" not in response.text
    assert "Jean" not in response.text


def test_binary_attachment_response_is_kind_only(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    document = {
        "resourceType": "DocumentReference",
        "id": "d1",
        "status": "current",
        "content": [{"attachment": {"contentType": "application/pdf", "data": "JVBERi0="}}],
    }
    response = client.post("/v1/pseudonymize", json={"payload": document})
    assert response.status_code == 422
    payload = response.json()
    assert payload["error"]["code"] == "BLOCK_UNSUPPORTED_BINARY"
    assert payload["error"]["kind"] == "binary_attachment"


def test_invalid_request_does_not_echo_values(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    response = client.post(
        "/v1/pseudonymize",
        json={"text": 123, "metadata": CUSHING_META},
    )
    assert response.status_code == 422
    assert "Jean" not in response.text
    assert response.json()["error"]["kind"] == "invalid_request"


def test_forward_rehydrates_adapter_response(lexicon, keyring) -> None:
    client = _client(lexicon, keyring, adapter=EchoAdapter())
    text = "M. Cushing présente un syndrome de Cushing."
    response = client.post(
        "/v1/proxy/forward",
        json={"text": text, "metadata": CUSHING_META},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["response"] == text
    serialized_manifest = json.dumps(body["manifest"])
    assert "Jean" not in serialized_manifest
    assert "Cushing" not in serialized_manifest


def test_forward_without_adapter_is_unavailable(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    response = client.post(
        "/v1/proxy/forward",
        json={"text": "M. Cushing.", "metadata": CUSHING_META},
    )
    assert response.status_code == 503
    assert response.json()["error"]["kind"] == "no_adapter"


def test_expired_sealed_context_is_rejected(lexicon, keyring) -> None:
    session = PseudonymizationSession("expired", DEFAULT_POLICY, delta_days=30)
    session.token_for("PATIENT", "Jean Cushing")
    token = seal_session(session, keyring, ttl_seconds=30, now=1000)
    client = _client(lexicon, keyring)
    response = client.post(
        "/v1/rehydrate",
        json={"sealed_context": token, "text": "[PATIENT_1]"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "SEALED_CONTEXT_EXPIRED"


def test_tampered_sealed_context_is_rejected(lexicon, keyring) -> None:
    session = PseudonymizationSession("tamper", DEFAULT_POLICY, delta_days=30)
    session.token_for("PATIENT", "Jean Cushing")
    token = seal_session(session, keyring, ttl_seconds=300)
    prefix, kid, nonce, ciphertext = token.split(".")
    tampered = ".".join([prefix, kid, nonce, ciphertext[:-2] + "AA"])
    client = _client(lexicon, keyring)
    response = client.post(
        "/v1/rehydrate",
        json={"sealed_context": tampered, "text": "[PATIENT_1]"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] in {
        "SEALED_CONTEXT_TAMPERED",
        "SEALED_CONTEXT_INVALID",
    }


def test_metrics_have_no_pii_labels(lexicon, keyring) -> None:
    client = _client(lexicon, keyring)
    client.post(
        "/v1/pseudonymize",
        json={"text": "M. Cushing, syndrome de Cushing.", "metadata": CUSHING_META},
    )
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "Cushing" not in response.text
    assert "Jean" not in response.text
    assert "fhir4sure_requests_total" in response.text


def test_unhandled_error_is_kind_only(lexicon, keyring) -> None:
    client = _client(lexicon, keyring, adapter=BrokenAdapter())
    response = client.post(
        "/v1/proxy/forward",
        json={"text": "M. Cushing.", "metadata": CUSHING_META},
    )
    assert response.status_code == 500
    assert response.json()["error"]["kind"] == "unhandled"
    assert "Cushing" not in response.text
    assert "upstream failure" not in response.text
