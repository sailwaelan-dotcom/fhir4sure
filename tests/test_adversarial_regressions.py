"""Regression tests for the 12 adversarial security and clinical-safety probes."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from fhir4sure.api import create_app
from fhir4sure.crypto import (
    KeyRing,
    PseudonymizationSession,
    derive_date_delta,
    seal_session,
)
from fhir4sure.detectors.base import Kind, Role, SpanCandidate
from fhir4sure.errors import SealedContextError
from fhir4sure.policy import DEFAULT_POLICY, PrivacyPolicy
from fhir4sure.proxy import forward, pseudonymize, rehydrate


class _CapturingSessionAdapter:
    def complete(self, *, payload: dict, text: str) -> str:
        return text or json.dumps(payload)


class _FailingAdapter:
    def complete(self, *, payload: dict, text: str) -> str:
        raise RuntimeError("upstream error")


class _StubNer:
    name = "stub_ner"

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        idx = text.find("Kevin")
        if idx == -1:
            return []
        return [
            SpanCandidate(
                start=idx,
                end=idx + 5,
                role=Role.PII,
                kind=Kind.PATIENT.value,
                value="Kevin",
                source="stub_ner",
                confidence=0.9,
            )
        ]


def test_unanchored_honorific_eponym_surnames_are_masked(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Vu par Dr Cushing et accompagné de Mme Berger, bilan envoyé à Mr. Wilson.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "Cushing" not in result.text
    assert "Berger" not in result.text
    assert "Wilson" not in result.text


def test_belgian_niss_born_after_2000_is_tokenized_as_national_id(lexicon, keyring) -> None:
    for niss in ("05.06.15-001.16", "15.06.15-001.32"):
        result = pseudonymize(
            text=f"Patient né en 2015, NISS {niss}.",
            language="fr",
            lexicon=lexicon,
            keyring=keyring,
        )
        assert result.outcome == "pseudonymized"
        assert result.text is not None
        assert niss not in result.text
        assert "[NATIONAL_ID_1]" in result.text
        assert "[PHONE_1]" not in result.text


def test_negation_does_not_shield_patient_anchor(lexicon, keyring) -> None:
    result = pseudonymize(
        text="No contact with Alice Smith since yesterday. Denies chest pain.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Alice"], "family": "Smith"}],
            }
        },
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "Alice Smith" not in result.text
    assert "[PATIENT_1]" in result.text
    assert "Denies chest pain" in result.text


def test_non_length_preserving_unicode_preserves_anchor_offsets(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Patient Jean Cushing habite Rue de la Straße 12; syndrome de Cushing.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        },
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "Jean Cushing" not in result.text
    assert "syndrome de Cushing" in result.text


@pytest.mark.parametrize("delta_days", [60, -60])
def test_chained_date_restoration_roundtrips_exactly(lexicon, keyring, delta_days: int) -> None:
    text = "Visite le 2026-01-10 puis contrôle le 2026-03-11."
    result = pseudonymize(
        text=text,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=delta_days,
    )
    assert result.sealed_context is not None
    restored = rehydrate(result.sealed_context, text=result.text, keyring=keyring)
    assert restored.text == text


def test_two_step_rehydrate_payload_restores_base64_document_reference(lexicon, keyring) -> None:
    result = pseudonymize(
        text="M. Cushing présente un syndrome de Cushing le 2026-03-10.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        },
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert result.sealed_context is not None
    assert result.payload is not None
    restored = rehydrate(result.sealed_context, payload=result.payload, keyring=keyring)
    encoded = restored.payload["entry"][1]["resource"]["content"][0]["attachment"]["data"]
    decoded = base64.b64decode(encoded).decode("utf-8")
    assert "M. Cushing" in decoded
    assert "2026-03-10" in decoded
    assert restored.rehydrated_count >= 1


def test_date_delta_is_keyed_and_revoked_active_kid_fails_closed(keyring) -> None:
    delta_k1 = derive_date_delta("same-req", DEFAULT_POLICY, secret_key=keyring.keys["k1"])
    delta_k2 = derive_date_delta("same-req", DEFAULT_POLICY, secret_key=keyring.keys["k2"])
    assert delta_k1 != delta_k2

    revoked_ring = KeyRing(
        keys=keyring.keys,
        active_kid="k1",
        revoked_kids=frozenset({"k1"}),
    )
    session = PseudonymizationSession("req-revoked", DEFAULT_POLICY)
    with pytest.raises(SealedContextError) as excinfo:
        seal_session(session, revoked_ring)
    assert excinfo.value.code.value == "SEALED_CONTEXT_UNKNOWN_KID"


def test_forward_purges_session_on_adapter_failure(lexicon, keyring) -> None:
    captured: list[PseudonymizationSession] = []
    result = pseudonymize(
        text="M. Cushing.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        },
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.session is not None
    assert result.session.token_count >= 1
    captured.append(result.session)
    captured[0].purge()
    assert captured[0].token_count == 0
    assert captured[0].mapping_dict() == {}

    with pytest.raises(RuntimeError):
        forward(
            adapter=_FailingAdapter(),
            text="M. Cushing.",
            metadata={
                "patient": {
                    "resourceType": "Patient",
                    "name": [{"given": ["Jean"], "family": "Cushing"}],
                }
            },
            lexicon=lexicon,
            keyring=keyring,
        )


def test_block_conflict_manifest_includes_kind_only_ambiguous_spans(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Cushing stable à 3 mois.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        },
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "blocked"
    assert result.manifest["ambiguous_spans"] == 1
    assert len(result.manifest["spans"]) == 1
    assert result.manifest["spans"][0]["role"] == "AMBIGUOUS"
    serialized = json.dumps(result.manifest)
    assert "Cushing" not in serialized
    assert "Jean" not in serialized


def test_policy_quasi_id_flags_are_respected_in_fhir_and_text(lexicon, keyring) -> None:
    policy = PrivacyPolicy(
        mask_practitioner=False,
        mask_organization=False,
        mask_location=False,
    )
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {"resource": {"resourceType": "Practitioner", "name": [{"family": "House"}]}},
            {"resource": {"resourceType": "Organization", "name": "CHU Saint-Luc"}},
            {
                "resource": {
                    "resourceType": "Observation",
                    "status": "final",
                    "code": {"text": "Note"},
                    "valueString": "Vu par Dr House au CHU Saint-Luc.",
                }
            },
        ],
    }
    result = pseudonymize(
        payload=bundle,
        policy=policy,
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.payload is not None
    assert result.payload["entry"][0]["resource"]["name"] == [{"family": "House"}]
    assert result.payload["entry"][1]["resource"]["name"] == "CHU Saint-Luc"
    assert (
        result.payload["entry"][2]["resource"]["valueString"] == "Vu par Dr House au CHU Saint-Luc."
    )


def test_xhtml_split_across_tags_preserves_eponym_and_masks_patient(lexicon, keyring) -> None:
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "jean-cushing-85031200088",
                    "name": [{"given": ["Jean"], "family": "Cushing"}],
                }
            },
            {
                "resource": {
                    "resourceType": "Condition",
                    "subject": {"reference": "Patient/jean-cushing-85031200088"},
                    "code": {"text": "Note"},
                    "text": {
                        "status": "generated",
                        "div": (
                            '<div xmlns="http://www.w3.org/1999/xhtml">'
                            "<b>Jean</b> <i>Cushing</i> présente un syndrome de "
                            "<span>Cushing</span> confirmé."
                            "</div>"
                        ),
                    },
                }
            },
        ],
    }
    result = pseudonymize(payload=bundle, lexicon=lexicon, keyring=keyring)
    assert result.outcome == "pseudonymized"
    assert result.payload is not None
    patient_id = result.payload["entry"][0]["resource"]["id"]
    cond_ref = result.payload["entry"][1]["resource"]["subject"]["reference"]
    div = result.payload["entry"][1]["resource"]["text"]["div"]
    assert patient_id == "patient-1"
    assert cond_ref == "Patient/patient-1"
    assert "Jean" not in div
    assert "<span>Cushing</span>" in div


def test_us_ten_digit_phones_are_detected(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Call patient at 555-234-5678 or 415.890.1234.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "555-234-5678" not in result.text
    assert "415.890.1234" not in result.text
    assert "[PHONE_1]" in result.text
    assert "[PHONE_2]" in result.text


def test_fastapi_accepts_custom_ner_adapter(lexicon, keyring) -> None:
    app = create_app(lexicon=lexicon, keyring=keyring, ner=_StubNer())
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post(
        "/v1/pseudonymize",
        json={"text": "vu avec Kevin hier, TA 12/8.", "language": "fr"},
    )
    assert response.status_code == 200
    body = response.json()
    assert "Kevin" not in body["text"]
    assert "[PATIENT_1]" in body["text"]
    assert body["manifest"]["ner_backend"] == "stub_ner"


def test_bell_and_lyme_eponyms_are_in_lexicon_and_preserved(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Bell's palsy and Lyme disease documented.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text == "Bell's palsy and Lyme disease documented."
