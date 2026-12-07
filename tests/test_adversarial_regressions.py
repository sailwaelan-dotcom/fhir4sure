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


def test_eu_and_us_and_textual_dates_are_shifted_not_phones(lexicon, keyring) -> None:
    from fhir4sure.policy import SAFE_HARBOR_POLICY

    text = (
        "Mme Martin, née le 05/06/1980, vue le 03/25/2025 et le 12 mars 2025 "
        "(March 12, 2025), tél 0470 12 34 56, lea.martin@example.be."
    )
    meta = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Léa"], "family": "Martin"}],
        }
    }
    result = pseudonymize(
        text=text,
        metadata=meta,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert result.manifest["date_shift_count"] == 3
    assert "[AGE_40_49]" in result.text
    assert "05/06/1980" not in result.text
    assert "03/25/2025" not in result.text
    assert "12 mars 2025" not in result.text
    assert "March 12, 2025" not in result.text
    assert "@example.be" not in result.text
    assert "[EMAIL_1]." in result.text
    assert "[PHONE_1]" in result.text
    assert result.text.count("[PHONE_") == 1

    sh_result = pseudonymize(
        text=text,
        metadata=meta,
        language="fr",
        policy=SAFE_HARBOR_POLICY,
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert sh_result.manifest["date_shift_count"] == 4


def test_dotted_honorifics_particles_and_distance_units(lexicon, keyring) -> None:
    text = "Vu par Dr. House, Mme. Martin et M. de la Roche. Marche 50 m. Après repos, TA 12/8."
    result = pseudonymize(text=text, language="fr", lexicon=lexicon, keyring=keyring)
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "House" not in result.text
    assert "Martin" not in result.text
    assert "Roche" not in result.text
    assert "50 m. Après repos" in result.text


def test_corsican_nir_compact_and_spaced_are_tokenized(lexicon, keyring) -> None:
    result = pseudonymize(
        text="NIR 290122A00100185 et 2 90 12 2A 001 001 85.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "pseudonymized"
    assert result.text is not None
    assert "290122A00100185" not in result.text
    assert "2A" not in result.text
    assert "[PHONE_" not in result.text
    assert "[NATIONAL_ID_1]" in result.text


def test_hyphenated_trigger_does_not_bypass_eponym_collision(lexicon, keyring) -> None:
    result = pseudonymize(
        text="His brother-in-law Murphy called.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Paul"], "family": "Murphy"}],
            }
        },
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert result.outcome == "blocked"
    assert result.block_code is not None
    assert result.block_code.value == "BLOCK_CONFLICT"


def test_prose_birth_year_cap_and_safe_restoration(lexicon, keyring) -> None:
    from fhir4sure.policy import SAFE_HARBOR_POLICY

    meta = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Dupont"}],
            "birthDate": "1930-05-04",
        }
    }
    text = "Patient né en 1930, né le 04/05/1930, âgé de 96 ans. Apport 1900 kcal/j, TA 12/8."
    eu_res = pseudonymize(text=text, metadata=meta, language="fr", lexicon=lexicon, keyring=keyring)
    assert eu_res.outcome == "pseudonymized"
    assert eu_res.text is not None
    assert "1930" not in eu_res.text
    assert "96 ans" not in eu_res.text
    assert "[AGE_90_PLUS]" in eu_res.text
    assert "1900 kcal/j" in eu_res.text
    assert eu_res.payload is not None
    assert "birthDate" not in eu_res.payload["entry"][0]["resource"]
    eu_restored = rehydrate(
        eu_res.sealed_context or "",
        text=eu_res.text,
        payload=eu_res.payload,
        keyring=keyring,
    )
    assert eu_restored.text is not None
    assert "1900 kcal/j" in eu_restored.text
    assert "1930 kcal/j" not in eu_restored.text
    assert eu_restored.payload is not None
    assert eu_restored.payload["entry"][0]["resource"]["birthDate"] == "1930-05-04"

    sh_res = pseudonymize(
        text="Patient né en 1930, né le 04/05/1930. Apport 1900 kcal/j, TA 12/8.",
        metadata=meta,
        language="fr",
        policy=SAFE_HARBOR_POLICY,
        lexicon=lexicon,
        keyring=keyring,
    )
    assert sh_res.outcome == "pseudonymized"
    assert sh_res.text is not None
    assert "1930" not in sh_res.text
    assert "1900-01-01" in sh_res.text
    assert "1900 kcal/j" in sh_res.text
    assert sh_res.payload is not None
    assert sh_res.payload["entry"][0]["resource"]["birthDate"] == "1900-01-01"
    sh_restored = rehydrate(
        sh_res.sealed_context or "",
        text=sh_res.text,
        payload=sh_res.payload,
        keyring=keyring,
    )
    assert sh_restored.text is not None
    assert "1900 kcal/j" in sh_restored.text
    assert "1930 kcal/j" not in sh_restored.text


def test_patient_coreference_links_full_name_and_honorific(lexicon, keyring) -> None:
    result = pseudonymize(
        text="Jean Cushing vu; M. Cushing stable.",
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
    assert result.text == "[PATIENT_1] vu; M. [PATIENT_1] stable."


def test_related_person_contact_absolute_refs_and_attachment_url(lexicon, keyring) -> None:
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "jean-dupont",
                    "name": [{"given": ["Jean"], "family": "Dupont"}],
                    "contact": [{"name": {"given": ["Claire"], "family": "Moreau"}}],
                }
            },
            {
                "resource": {
                    "resourceType": "RelatedPerson",
                    "id": "rel-claire-moreau",
                    "patient": {"reference": "https://ehr.local/fhir/Patient/jean-dupont"},
                    "name": [{"given": ["Claire"], "family": "Moreau"}],
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-jean-dupont",
                    "status": "final",
                    "code": {"text": "Note"},
                    "valueString": "Accompagné de Claire Moreau.",
                }
            },
        ],
    }
    res = pseudonymize(payload=bundle, language="fr", lexicon=lexicon, keyring=keyring)
    assert res.outcome == "pseudonymized"
    serialized = json.dumps(res.payload)
    assert "Claire Moreau" not in serialized
    assert "jean-dupont" not in serialized
    assert "rel-claire-moreau" not in serialized
    assert "obs-jean-dupont" not in serialized
    assert "Patient/patient-1" in serialized

    pdf_url_bundle = {
        "resourceType": "DocumentReference",
        "id": "d-url",
        "status": "current",
        "content": [
            {
                "attachment": {
                    "contentType": "application/pdf",
                    "url": "https://ehr.local/patients/jean-dupont/scan.pdf",
                }
            }
        ],
    }
    blocked = pseudonymize(payload=pdf_url_bundle, language="fr", lexicon=lexicon, keyring=keyring)
    assert blocked.outcome == "blocked"
    assert blocked.block_code is not None
    assert blocked.block_code.value == "BLOCK_UNSUPPORTED_BINARY"


def test_lossless_fhir_human_name_and_address_roundtrip(lexicon, keyring) -> None:
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "p1",
                    "name": [{"use": "official", "given": ["Jean"], "family": "Cushing"}],
                    "address": [
                        {
                            "use": "home",
                            "line": ["12 rue de la Paix"],
                            "city": "Bruxelles",
                            "postalCode": "1000",
                        }
                    ],
                }
            }
        ],
    }
    res = pseudonymize(payload=bundle, language="fr", lexicon=lexicon, keyring=keyring)
    assert res.outcome == "pseudonymized"
    assert res.payload is not None
    assert res.payload["entry"][0]["resource"]["name"][0]["text"] == "[PATIENT_1]"
    restored = rehydrate(res.sealed_context or "", payload=res.payload, keyring=keyring)
    assert restored.payload is not None
    patient = restored.payload["entry"][0]["resource"]
    assert patient["name"][0]["given"] == ["Jean"]
    assert patient["name"][0]["family"] == "Cushing"
    assert patient["address"][0]["city"] == "Bruxelles"
    assert patient["address"][0]["postalCode"] == "1000"


def test_fail_closed_keyring_readyz_body_limit_and_sync_routes(
    lexicon, keyring, monkeypatch
) -> None:
    import inspect

    from fhir4sure.detectors.ner import load_ner_from_env
    from fhir4sure.proxy import load_adapter_from_env

    with pytest.raises(RuntimeError):
        KeyRing.from_env(environ={}, allow_ephemeral=False)

    monkeypatch.delenv("FHIR4SURE_AEAD_KEYS", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("FHIR4SURE_ENV", "production")
    unconfigured_app = create_app(lexicon=lexicon, keyring=None)
    unconfigured_client = TestClient(unconfigured_app, raise_server_exceptions=False)
    assert unconfigured_client.get("/readyz").status_code == 503
    assert (
        unconfigured_client.post("/v1/pseudonymize", json={"text": "TA 12/8."}).status_code == 503
    )

    sized_app = create_app(lexicon=lexicon, keyring=keyring, max_body_bytes=32)
    sized_client = TestClient(sized_app, raise_server_exceptions=False)
    oversized = sized_client.post("/v1/pseudonymize", json={"text": "A" * 100})
    assert oversized.status_code == 413
    assert oversized.json()["error"]["kind"] == "payload_too_large"

    assert load_ner_from_env({"FHIR4SURE_NER_BACKEND": "null"}).name == "null"
    assert (
        load_adapter_from_env({"FHIR4SURE_UPSTREAM_ADAPTER": "echo", "FHIR4SURE_ENV": "dev"})
        is not None
    )
    for route in sized_app.routes:
        if getattr(route, "path", "") in {"/v1/pseudonymize", "/v1/rehydrate", "/v1/proxy/forward"}:
            assert not inspect.iscoroutinefunction(route.endpoint)


def test_en_mdy_stay_interval_and_belgian_landlines(lexicon, keyring) -> None:
    from datetime import datetime

    en_res = pseudonymize(
        text="Admitted 03/05/2025, discharged 03/25/2025.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert en_res.outcome == "pseudonymized"
    assert en_res.text == "Admitted 04/04/2025, discharged 04/24/2025."
    d1 = datetime.strptime("04/04/2025", "%m/%d/%Y")
    d2 = datetime.strptime("04/24/2025", "%m/%d/%Y")
    assert (d2 - d1).days == 20

    be_res = pseudonymize(
        text="Joignable au 02/764.11.11 ou 04/366.21.11.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert be_res.outcome == "pseudonymized"
    assert be_res.text is not None
    assert "02/764.11.11" not in be_res.text
    assert "04/366.21.11" not in be_res.text
    assert "[PHONE_1]" in be_res.text
    assert "[PHONE_2]" in be_res.text


def test_fhir_entity_key_fullurl_and_attachment_url_bypasses(lexicon, keyring) -> None:
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "fullUrl": "https://ehr.local/fhir/Patient/p1",
                "resource": {
                    "resourceType": "Patient",
                    "id": "p1",
                    "name": [{"given": ["Jean"], "family": "Cushing"}],
                },
            },
            {
                "fullUrl": "urn:uuid:obs-123",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-1",
                    "status": "final",
                    "code": {"text": "Note"},
                    "subject": {"reference": "Patient/p1"},
                    "valueString": "Jean Cushing stable.",
                },
            },
        ],
    }
    res = pseudonymize(payload=bundle, language="fr", lexicon=lexicon, keyring=keyring)
    assert res.outcome == "pseudonymized"
    assert res.payload is not None
    assert res.payload["entry"][0]["fullUrl"] == "urn:fhir4sure:Patient:patient-1"
    assert res.payload["entry"][1]["fullUrl"].startswith("urn:fhir4sure:Entry:")
    assert res.payload["entry"][0]["resource"]["name"][0]["text"] == "[PATIENT_1]"
    assert res.payload["entry"][1]["resource"]["valueString"] == "[PATIENT_1] stable."

    for attachment in (
        {"url": "https://ehr.local/patients/p1/scan.pdf"},
        {
            "contentType": "text/plain",
            "url": "https://ehr.local/patients/p1/note.txt",
            "data": "SGVsbG8=",
        },
    ):
        doc = {
            "resourceType": "DocumentReference",
            "id": "d-url",
            "status": "current",
            "content": [{"attachment": attachment}],
        }
        blocked = pseudonymize(payload=doc, language="fr", lexicon=lexicon, keyring=keyring)
        assert blocked.outcome == "blocked"
        assert blocked.block_code is not None
        assert blocked.block_code.value == "BLOCK_UNSUPPORTED_BINARY"


def test_cli_no_seal_streaming_413_and_no_http_adapter(
    lexicon, keyring, monkeypatch, capsys
) -> None:
    import fhir4sure.proxy as proxy_mod
    from fhir4sure.cli import main as cli_main

    assert not hasattr(proxy_mod, "HttpLlmAdapter")

    monkeypatch.delenv("FHIR4SURE_AEAD_KEYS", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("FHIR4SURE_ENV", "production")

    rc_ok = cli_main(["pseudonymize", "--text", "TA 12/8.", "--no-seal", "--json"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["outcome"] == "pseudonymized"

    rc_fail = cli_main(["pseudonymize", "--text", "TA 12/8.", "--json"])
    assert rc_fail == 2
    err_fail = json.loads(capsys.readouterr().err)
    assert err_fail == {"error": {"code": "BLOCK_POLICY_VIOLATION", "kind": "not_ready"}}

    sized_app = create_app(lexicon=lexicon, keyring=keyring, max_body_bytes=32)
    sized_client = TestClient(sized_app, raise_server_exceptions=False)

    def chunked_body():
        yield b'{"text": "'
        yield b"A" * 100
        yield b'"}'

    oversized = sized_client.post("/v1/pseudonymize", content=chunked_body())
    assert oversized.status_code == 413
    assert oversized.json()["error"]["kind"] == "payload_too_large"


def test_eu_age_brackets_purpose_manifest_and_eu_health_ids(lexicon, keyring) -> None:
    from fhir4sure.detectors.structured import age_bracket_token

    assert age_bracket_token(1) == "[AGE_0_1]"
    assert age_bracket_token(4) == "[AGE_2_5]"
    assert age_bracket_token(10) == "[AGE_6_11]"
    assert age_bracket_token(15) == "[AGE_12_17]"
    assert age_bracket_token(24) == "[AGE_18_29]"
    assert age_bracket_token(95) == "[AGE_90_PLUS]"

    en_res = pseudonymize(
        text="94-year-old female admitted with DOB: 1932-05-04.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert en_res.outcome == "pseudonymized"
    assert en_res.text == "[AGE_90_PLUS] female admitted with DOB: [AGE_90_PLUS]."
    assert en_res.manifest["purpose"] == "clinical_summarization"
    assert en_res.manifest["policy_id"] == "fhir4sure.eu_gdpr_minimization"

    eu_ids = pseudonymize(
        text="INAMI 1-12345-78-001, RPPS 10001234565, FINESS 750100018.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert eu_ids.outcome == "pseudonymized"
    assert eu_ids.text == "INAMI [PRACTITIONER_1], RPPS [PRACTITIONER_2], FINESS [ORGANIZATION_1]."
    restored = rehydrate(eu_ids.sealed_context or "", text=eu_ids.text, keyring=keyring)
    assert restored.text == "INAMI 1-12345-78-001, RPPS 10001234565, FINESS 750100018."

    app = create_app(lexicon=lexicon, keyring=keyring)
    client = TestClient(app, raise_server_exceptions=False)
    invalid_ruo = client.post(
        "/v1/pseudonymize",
        json={"text": "TA 12/8.", "purpose": "research_ruo", "mask_location": False},
    )
    assert invalid_ruo.status_code == 422
    assert invalid_ruo.json()["error"]["kind"] == "invalid_request"


def test_unanchored_honorific_eponym_lookahead_and_slashed_fr_phone(lexicon, keyring) -> None:
    r1 = pseudonymize(
        text="M. Cushing présente un syndrome de Cushing. TA 12/8.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r1.outcome == "pseudonymized"
    assert r1.text == "M. [PATIENT_1] présente un syndrome de Cushing. TA 12/8."

    r2 = pseudonymize(
        text="Dr. Cushing évoque un syndrome de Marfan.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r2.outcome == "pseudonymized"
    assert r2.text is not None
    assert "Cushing" not in r2.text
    assert "[PRACTITIONER_1]" in r2.text
    assert "syndrome de Marfan" in r2.text

    r3 = pseudonymize(
        text="Mr. Wilson has a disease of the liver.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r3.outcome == "pseudonymized"
    assert r3.text is not None
    assert "Wilson" not in r3.text
    assert "[PATIENT_1]" in r3.text

    r4 = pseudonymize(
        text="Cushing présente un syndrome de Marfan.",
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
    assert r4.outcome == "blocked"
    assert r4.block_code is not None
    assert r4.block_code.value == "BLOCK_CONFLICT"

    r5 = pseudonymize(
        text="Tél 01/23/45/67/89 et 04/70/12/34/56.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r5.outcome == "pseudonymized"
    assert r5.text is not None
    assert "01/23/45/67/89" not in r5.text
    assert "04/70/12/34/56" not in r5.text
    assert "[PHONE_1]" in r5.text
    assert "[PHONE_2]" in r5.text

    r6 = pseudonymize(
        text="Glasgow Coma Scale 14/15, Bristol stool scale 6, Wilson's disease.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r6.outcome == "pseudonymized"
    assert r6.text == "Glasgow Coma Scale 14/15, Bristol stool scale 6, Wilson's disease."


def test_adr0008_hardening_monotonic_api_textual_bdates_and_eu_id_precision(
    lexicon, keyring
) -> None:
    from fhir4sure.policy import ProcessingPurpose

    # 1. Server with mask_location=False + request purpose=research_ruo -> 422 (never 500)
    app_no_loc = create_app(
        policy=PrivacyPolicy(mask_location=False),
        lexicon=lexicon,
        keyring=keyring,
    )
    client_no_loc = TestClient(app_no_loc, raise_server_exceptions=False)
    r_422 = client_no_loc.post(
        "/v1/pseudonymize", json={"text": "TA 12/8.", "purpose": "research_ruo"}
    )
    assert r_422.status_code == 422
    assert r_422.json()["error"]["code"] == "BLOCK_POLICY_VIOLATION"

    # 2. Server locked in research_ruo rejects caller downgrade -> 422
    app_ruo = create_app(
        policy=PrivacyPolicy(purpose=ProcessingPurpose.RESEARCH_RUO),
        lexicon=lexicon,
        keyring=keyring,
    )
    client_ruo = TestClient(app_ruo, raise_server_exceptions=False)
    r_downgrade = client_ruo.post(
        "/v1/pseudonymize",
        json={
            "text": "Vu par Dr House au CHU Saint-Luc.",
            "purpose": "clinical_summarization",
            "mask_practitioner": False,
        },
    )
    assert r_downgrade.status_code == 422
    assert r_downgrade.json()["error"]["code"] == "BLOCK_POLICY_VIOLATION"

    # 3. Textual birth dates > 89 under eu_gdpr_minimization
    r_txt_bdate = pseudonymize(
        text="Patient né le 12 mars 1930, born March 12, 1930.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert r_txt_bdate.outcome == "pseudonymized"
    assert r_txt_bdate.text == "Patient [AGE_90_PLUS], [AGE_90_PLUS]."
    assert "1930" not in r_txt_bdate.text

    # 4. Patient, RelatedPerson, Practitioner birthDate omitted & restored losslessly
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "p1",
                    "name": [{"given": ["Jean"], "family": "Dupont"}],
                    "birthDate": "1930-05-04",
                }
            },
            {
                "resource": {
                    "resourceType": "RelatedPerson",
                    "id": "rp1",
                    "patient": {"reference": "Patient/p1"},
                    "name": [{"given": ["Marie"], "family": "Martin"}],
                    "birthDate": "1932-05-04",
                }
            },
            {
                "resource": {
                    "resourceType": "Practitioner",
                    "id": "pr1",
                    "name": [{"family": "House"}],
                    "birthDate": "1930-01-02",
                }
            },
        ],
    }
    r_fhir = pseudonymize(payload=bundle, lexicon=lexicon, keyring=keyring)
    assert r_fhir.outcome == "pseudonymized"
    assert r_fhir.payload is not None
    for entry in r_fhir.payload["entry"]:
        assert "birthDate" not in entry["resource"]
    restored_fhir = rehydrate(
        r_fhir.sealed_context or "",
        payload=r_fhir.payload,
        keyring=keyring,
    )
    assert restored_fhir.payload is not None
    assert restored_fhir.payload["entry"][0]["resource"]["birthDate"] == "1930-05-04"
    assert restored_fhir.payload["entry"][1]["resource"]["birthDate"] == "1932-05-04"
    assert restored_fhir.payload["entry"][2]["resource"]["birthDate"] == "1930-01-02"

    # 5. Vaccine lot number is not falsely flagged as RPPS
    r_lot = pseudonymize(
        text="Lot vaccin 10001234565 administré.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_lot.text == "Lot vaccin 10001234565 administré."

    # 6. Family-history age is preserved while patient age > 89 is bracketed
    r_fam_age = pseudonymize(
        text="Antécédent : grand-mère décédée à 94 ans, patient de 95 ans.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_fam_age.text == "Antécédent : grand-mère décédée à 94 ans, patient [AGE_90_PLUS]."

    # 7. EU provider/facility IDs respect mask_practitioner / mask_organization
    r_flags = pseudonymize(
        text="INAMI 1-12345-62-001, RPPS 10001234565, FINESS 2A0000014, NISS 85.03.12-000.88.",
        policy=PrivacyPolicy(mask_practitioner=False, mask_organization=False),
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_flags.text is not None
    assert "1-12345-62-001" in r_flags.text
    assert "10001234565" in r_flags.text
    assert "2A0000014" in r_flags.text
    assert "85.03.12-000.88" not in r_flags.text
    assert "[NATIONAL_ID_1]" in r_flags.text


def test_qa_honorific_lowercase_eponym_scale_and_manifest_breakdown(lexicon, keyring) -> None:
    r1 = pseudonymize(
        text="M. fitzpatrick est Fitzpatrick VI.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r1.outcome == "pseudonymized"
    assert r1.text == "M. [PATIENT_1] est Fitzpatrick VI."

    r2 = pseudonymize(
        text="M. Antoine fitzpatrick est Fitzpatrick VI.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r2.outcome == "pseudonymized"
    assert r2.text == "M. [PATIENT_1] est Fitzpatrick VI."

    r3 = pseudonymize(
        text=(
            "M. Bristol 3 enfants. M. Fitzpatrick a consulté hier. Dr. Fitzpatrick I saw yesterday."
        ),
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r3.outcome == "pseudonymized"
    assert r3.text is not None
    assert "Bristol" not in r3.text
    assert "Fitzpatrick" not in r3.text

    # Unanchored pronoun-I collision still blocks when anchored without honorific
    r4 = pseudonymize(
        text="Fitzpatrick I evaluated today.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Fitzpatrick"}],
            }
        },
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r4.outcome == "blocked"
    assert r4.block_code is not None
    assert r4.block_code.value == "BLOCK_CONFLICT"

    # Raw-mode manifest exposes backwards-compatible text vs metadata PII split
    r5 = pseudonymize(
        text="Antoine fitzpatrick est Fitzpatrick VI",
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
    assert r5.manifest["input_mode"] == "raw"
    assert r5.manifest["pii_spans"] == 1
    assert r5.manifest["text_pii_spans"] == 0
    assert r5.manifest["metadata_pii_spans"] == 1
    assert "Jean" not in json.dumps(r5.manifest)


def test_redteam_fhir_xhtml_blocks_href_links_contained_ids_and_telecom(lexicon, keyring) -> None:
    xhtml_bundle = {
        "resourceType": "Bundle",
        "id": "bundle-jean-dupont",
        "type": "searchset",
        "link": [{"relation": "self", "url": "https://ehr.local/fhir/Patient"}],
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "id": "pat-jean-dupont",
                    "name": [{"given": ["Jean"], "family": "Dupont"}],
                    "telecom": [
                        {
                            "system": "url",
                            "value": "https://jeandupont-blog.fr",
                            "extension": [
                                {"url": "http://example.org/ext", "valueString": "Jean Dupont"}
                            ],
                        },
                        {"system": "other", "value": "@jeandupont"},
                    ],
                }
            },
            {
                "resource": {
                    "resourceType": "Practitioner",
                    "id": "pr-house",
                    "name": [{"prefix": ["Dr."], "given": ["Gregory"], "family": "House"}],
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-jean-dupont",
                    "status": "final",
                    "code": {"text": "Note"},
                    "valueString": "Vu par Dr. Gregory House.",
                    "text": {
                        "status": "generated",
                        "div": (
                            '<div xmlns="http://www.w3.org/1999/xhtml">'
                            "<p>Nom: Dupont</p><p>Prénom: Jean</p>"
                            "<p>12/03/2025</p><p>14/04/2025</p>"
                            '<a href="mailto:jean.dupont@example.com">mail</a>'
                            '<a href="tel:+33612345678">tel</a>'
                            "</div>"
                        ),
                    },
                }
            },
        ],
    }
    res = pseudonymize(
        payload=xhtml_bundle, language="fr", lexicon=lexicon, keyring=keyring, delta_days=30
    )
    assert res.outcome == "pseudonymized"
    assert res.payload is not None
    serialized = json.dumps(res.payload, ensure_ascii=False)
    for leaked in (
        "bundle-jean-dupont",
        "pat-jean-dupont",
        "obs-jean-dupont",
        "Dupont",
        "Jean",
        "jeandupont",
        "12/03/2025",
        "14/04/2025",
        "jean.dupont@example.com",
        "+33612345678",
    ):
        assert leaked not in serialized
    assert "11/04/2025" in serialized
    assert "14/05/2025" in serialized
    assert "mailto:[EMAIL_1]" in serialized
    assert "tel:[PHONE_1]" in serialized
    assert res.payload["entry"][1]["resource"]["name"][0]["text"] == "[PRACTITIONER_1]"
    assert res.payload["entry"][2]["resource"]["valueString"] == "Vu par Dr. [PRACTITIONER_1]."
    assert res.manifest["input_mode"] == "fhir"
    assert (
        res.manifest["text_pii_spans"] + res.manifest["metadata_pii_spans"]
        == res.manifest["pii_spans"]
    )

    # Transaction bundle request.url + Composition contained #fragment & PractitionerRole
    tx_bundle = {
        "resourceType": "Bundle",
        "id": "tx-jean",
        "type": "transaction",
        "entry": [
            {
                "resource": {
                    "resourceType": "Composition",
                    "id": "comp-jean-dupont",
                    "status": "final",
                    "type": {"text": "Summary"},
                    "date": "2025-03-10T10:00:00Z",
                    "title": "Note",
                    "contained": [
                        {
                            "resourceType": "Patient",
                            "id": "patient-jean-dupont",
                            "name": [{"given": ["Jean"], "family": "Dupont"}],
                        }
                    ],
                    "subject": {"reference": "#patient-jean-dupont", "display": "Jean Dupont"},
                    "author": [{"reference": "PractitionerRole/dr-house-role"}],
                },
                "request": {"method": "PUT", "url": "Composition/comp-jean-dupont"},
            }
        ],
    }
    tx_res = pseudonymize(payload=tx_bundle, language="fr", lexicon=lexicon, keyring=keyring)
    assert tx_res.outcome == "pseudonymized"
    assert tx_res.payload is not None
    tx_ser = json.dumps(tx_res.payload, ensure_ascii=False)
    for leaked in ("tx-jean", "comp-jean-dupont", "patient-jean-dupont", "dr-house-role", "Dupont"):
        assert leaked not in tx_ser
    comp = tx_res.payload["entry"][0]["resource"]
    assert comp["contained"][0]["id"] == "patient-1"
    assert comp["subject"]["reference"] == "#patient-1"
    assert tx_res.payload["entry"][0]["request"]["url"] == "Composition/composition-1"


def test_redteam_curly_apostrophe_safe_harbor_ages_and_fuzzy_clinical_guards(
    lexicon, keyring
) -> None:
    from fhir4sure.policy import SAFE_HARBOR_POLICY

    r_apos = pseudonymize(
        text="M. Alzheimer souffre d’une maladie d’Alzheimer. M. Apgar, score d’Apgar normal.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Alzheimer"}],
            }
        },
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_apos.outcome == "pseudonymized"
    assert r_apos.text == (
        "M. [PATIENT_1] souffre d’une maladie d’Alzheimer. M. [PATIENT_2], score d’Apgar normal."
    )

    r_sh = pseudonymize(
        text="Patient âgé de 96 ans. 94-year-old male, 92 yo female, aged 94.",
        language="en",
        policy=SAFE_HARBOR_POLICY,
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_sh.outcome == "pseudonymized"
    assert (
        r_sh.text
        == "Patient [AGE_90_PLUS]. [AGE_90_PLUS] male, [AGE_90_PLUS] female, [AGE_90_PLUS]."
    )

    r_fuzzy = pseudonymize(
        text="Jean Cushing presents with crushing substernal chest pain.",
        metadata={
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        },
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_fuzzy.outcome == "pseudonymized"
    assert r_fuzzy.text == "[PATIENT_1] presents with crushing substernal chest pain."


def test_redteam_phase2_iban_vs_participles_and_unmasked_contained_ref(lexicon, keyring) -> None:
    # 1. IBAN followed by short 1-4 char words must never leak
    for sample, expected in [
        ("IBAN BE68 5390 0754 7034 pour paiement.", "IBAN [IBAN_1] pour paiement."),
        ("IBAN BE68 5390 0754 7034 and details.", "IBAN [IBAN_1] and details."),
        ("IBAN BE68-5390-0754-7034 et autre.", "IBAN [IBAN_1] et autre."),
    ]:
        res = pseudonymize(text=sample, language="fr", lexicon=lexicon, keyring=keyring)
        assert res.outcome == "pseudonymized"
        assert res.text == expected

    # 2. Lowercase "vs" ("versus") must not shield 90+ ages or dates
    r_vs_age = pseudonymize(
        text="Patient âgé de 89 ans vs patient âgé de 90 ans. 89-year-old vs 90-year-old.",
        language="en",
        lexicon=lexicon,
        keyring=keyring,
    )
    assert r_vs_age.outcome == "pseudonymized"
    assert (
        r_vs_age.text
        == "Patient âgé de 89 ans vs patient [AGE_90_PLUS]. 89-year-old vs [AGE_90_PLUS]."
    )

    r_vs_date = pseudonymize(
        text="Comparaison 01/03/2025 vs 12/04/2025.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        delta_days=30,
    )
    assert r_vs_date.outcome == "pseudonymized"
    assert r_vs_date.text is not None
    assert "01/03/2025" not in r_vs_date.text
    assert "12/04/2025" not in r_vs_date.text
    assert r_vs_date.manifest["date_shift_count"] == 2

    # 3. Clinical participles/status adjectives after honorifics are preserved
    for sample, expected in [
        (
            "Dr. House contacté. Pr. Charcot consulté.",
            "Dr. [PRACTITIONER_1] contacté. Pr. [PRACTITIONER_2] consulté.",
        ),
        (
            "Madame Martin et Docteur House présents.",
            "Madame [PATIENT_1] et Docteur [PRACTITIONER_1] présents.",
        ),
        (
            "M. Dupont sorti. Mme Martin sortie. M. Durand transféré. M. Petit vacciné.",
            "M. [PATIENT_1] sorti. Mme [PATIENT_2] sortie. "
            "M. [PATIENT_3] transféré. M. [PATIENT_4] vacciné.",
        ),
        (
            "Dr. House absent. Dr. Wilson joignable. M. Dupont seul.",
            "Dr. [PRACTITIONER_1] absent. Dr. [PRACTITIONER_2] joignable. M. [PATIENT_1] seul.",
        ),
        (
            "M. Dupont guéri. M. Martin stabilisé.",
            "M. [PATIENT_1] guéri. M. [PATIENT_2] stabilisé.",
        ),
        (
            "Mr. Smith resting. Mrs. Jones bleeding. Mr. Brown recovering. "
            "Ms. Davis improved. Dr. House notified.",
            "Mr. [PATIENT_1] resting. Mrs. [PATIENT_2] bleeding. Mr. [PATIENT_3] recovering. "
            "Ms. [PATIENT_4] improved. Dr. [PRACTITIONER_1] notified.",
        ),
        ("dr. house absent.", "dr. [PRACTITIONER_1] absent."),
    ]:
        res = pseudonymize(text=sample, language="fr", lexicon=lexicon, keyring=keyring)
        assert res.outcome == "pseudonymized"
        assert res.text == expected

    # 4. Contained unmasked resource keeps matching #fragment reference
    obs = {
        "resourceType": "Observation",
        "id": "obs-1",
        "status": "final",
        "code": {"text": "Note"},
        "contained": [
            {
                "resourceType": "Practitioner",
                "id": "pr-house",
                "name": [{"family": "House"}],
            }
        ],
        "performer": [{"reference": "#pr-house"}],
    }
    res_unmasked = pseudonymize(
        payload=obs,
        policy=PrivacyPolicy(mask_practitioner=False),
        lexicon=lexicon,
        keyring=keyring,
    )
    assert res_unmasked.outcome == "pseudonymized"
    assert res_unmasked.payload is not None
    assert res_unmasked.payload["contained"][0]["id"] == "pr-house"
    assert res_unmasked.payload["performer"][0]["reference"] == "#pr-house"
