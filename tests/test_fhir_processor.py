from __future__ import annotations

import base64
import json

import pytest

from fhir4sure.crypto import PseudonymizationSession
from fhir4sure.errors import BlockedError
from fhir4sure.fhir_processor import (
    FhirProcessor,
    collect_text_values,
    rehydrate_fhir_payload,
    validate_fhir_payload,
)
from fhir4sure.policy import DEFAULT_POLICY


def _patient(name: str = "Jean Cushing", **extra) -> dict:
    given, family = name.split(" ", 1)
    resource = {
        "resourceType": "Patient",
        "id": "p1",
        "name": [{"given": [given], "family": family}],
    }
    resource.update(extra)
    return resource


def _bundle(*resources: dict) -> dict:
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [{"resource": resource} for resource in resources],
    }


def _process(payload: dict, lexicon, metadata: dict | None = None):
    policy = DEFAULT_POLICY
    session = PseudonymizationSession("test", policy, delta_days=30)
    processor = FhirProcessor(lexicon, policy, "fr")
    return processor.process_fhir(payload, metadata, session)


def test_valid_bundle_is_accepted(lexicon) -> None:
    validate_fhir_payload(_bundle(_patient()))


def test_invalid_nested_resource_is_rejected() -> None:
    with pytest.raises(BlockedError) as excinfo:
        validate_fhir_payload({"resourceType": "Patient", "name": "Jean Cushing"})
    assert excinfo.value.code.value == "BLOCK_INVALID_FHIR"


def test_text_div_is_scrubbed(lexicon) -> None:
    observation = {
        "resourceType": "Observation",
        "id": "o1",
        "status": "final",
        "code": {"text": "Note"},
        "subject": {"reference": "Patient/p1", "display": "Jean Cushing"},
        "text": {
            "status": "generated",
            "div": (
                '<div xmlns="http://www.w3.org/1999/xhtml">'
                "Jean Cushing, TA 12/8, syndrome de Cushing."
                "</div>"
            ),
        },
    }
    result = _process(_bundle(_patient(), observation), lexicon)
    serialized = json.dumps(result.payload)
    assert "Jean Cushing" not in serialized
    assert "[PATIENT_1]" in serialized
    assert "syndrome de Cushing" in serialized
    assert "TA 12/8" in serialized


def test_reference_display_and_extension_are_scrubbed(lexicon) -> None:
    observation = {
        "resourceType": "Observation",
        "id": "o2",
        "status": "final",
        "code": {"text": "Note"},
        "subject": {"reference": "Patient/p1", "display": "Jean Cushing"},
        "extension": [{"url": "http://example.org/author", "valueString": "Jean Cushing"}],
        "note": [{"text": "syndrome de Cushing"}],
    }
    result = _process(_bundle(_patient(), observation), lexicon)
    serialized = json.dumps(result.payload)
    assert "Jean Cushing" not in serialized
    assert "syndrome de Cushing" in serialized


def test_base64_text_attachment_is_decoded_scrubbed_and_reencoded(lexicon) -> None:
    note = "Jean Cushing, TA 12/8, syndrome de Cushing."
    document = {
        "resourceType": "DocumentReference",
        "id": "d1",
        "status": "current",
        "content": [
            {
                "attachment": {
                    "contentType": "text/plain",
                    "data": base64.b64encode(note.encode()).decode(),
                }
            }
        ],
    }
    result = _process(_bundle(_patient(), document), lexicon)
    encoded = result.payload["entry"][1]["resource"]["content"][0]["attachment"]["data"]
    decoded = base64.b64decode(encoded).decode()
    assert "Jean Cushing" not in decoded
    assert "[PATIENT_1]" in decoded
    assert "TA 12/8" in decoded
    assert "syndrome de Cushing" in decoded


@pytest.mark.parametrize("content_type", ["application/pdf", "image/png", "application/dicom"])
def test_binary_attachments_fail_closed(lexicon, content_type: str) -> None:
    document = {
        "resourceType": "DocumentReference",
        "id": "d2",
        "status": "current",
        "content": [
            {
                "attachment": {
                    "contentType": content_type,
                    "data": base64.b64encode(b"%PDF-1.7").decode(),
                }
            }
        ],
    }
    with pytest.raises(BlockedError) as excinfo:
        _process(_bundle(_patient(), document), lexicon)
    assert excinfo.value.code.value == "BLOCK_UNSUPPORTED_BINARY"


def test_missing_content_type_fails_closed(lexicon) -> None:
    document = {
        "resourceType": "DocumentReference",
        "id": "d3",
        "status": "current",
        "content": [{"attachment": {"data": base64.b64encode(b"note").decode()}}],
    }
    with pytest.raises(BlockedError) as excinfo:
        _process(_bundle(_patient(), document), lexicon)
    assert excinfo.value.code.value == "BLOCK_UNSUPPORTED_BINARY"


def test_undecodable_text_attachment_fails_closed(lexicon) -> None:
    document = {
        "resourceType": "DocumentReference",
        "id": "d4",
        "status": "current",
        "content": [{"attachment": {"contentType": "text/plain", "data": "!!!"}}],
    }
    with pytest.raises(BlockedError) as excinfo:
        _process(_bundle(_patient(), document), lexicon)
    assert excinfo.value.code.value == "BLOCK_UNSUPPORTED_BINARY"


def test_eu_gdpr_omits_birth_date_and_restores_losslessly(lexicon) -> None:
    for bdate in ("1932-05-04", "1985-03-12"):
        result = _process(_bundle(_patient(birthDate=bdate)), lexicon)
        assert "birthDate" not in result.payload["entry"][0]["resource"]
        restored, _, _, _ = rehydrate_fhir_payload(
            result.payload,
            result.session.mapping_dict(),
            result.session.date_shifts,
            structured_restorations=result.session.structured_restorations,
        )
        assert restored["entry"][0]["resource"]["birthDate"] == bdate


def test_safe_harbor_profile_caps_old_birth_date_and_shifts_recent(lexicon) -> None:
    from fhir4sure.policy import SAFE_HARBOR_POLICY

    session_old = PseudonymizationSession("test-sh-old", SAFE_HARBOR_POLICY, delta_days=30)
    res_old = FhirProcessor(lexicon, SAFE_HARBOR_POLICY, "fr").process_fhir(
        _bundle(_patient(birthDate="1932-05-04")), None, session_old
    )
    assert res_old.payload["entry"][0]["resource"]["birthDate"] == "1900-01-01"

    session_recent = PseudonymizationSession("test-sh-recent", SAFE_HARBOR_POLICY, delta_days=30)
    res_recent = FhirProcessor(lexicon, SAFE_HARBOR_POLICY, "fr").process_fhir(
        _bundle(_patient(birthDate="1985-03-12")), None, session_recent
    )
    assert res_recent.payload["entry"][0]["resource"]["birthDate"] == "1985-04-11"
    restored, _, _, _ = rehydrate_fhir_payload(
        res_recent.payload,
        res_recent.session.mapping_dict(),
        res_recent.session.date_shifts,
    )
    assert restored["entry"][0]["resource"]["birthDate"] == "1985-03-12"


def test_location_name_collision_is_structured_pii_not_ambiguous(lexicon) -> None:
    location = {
        "resourceType": "Location",
        "id": "l1",
        "name": "Bristol",
        "address": {"city": "Bristol"},
    }
    result = _process(_bundle(location), lexicon)
    assert result.payload["entry"][0]["resource"]["name"] == "[LOCATION_1]"
    assert result.payload["entry"][0]["resource"]["address"]["text"] == "[ADDRESS_1]"


def test_raw_mode_builds_valid_r4b_bundle(lexicon) -> None:
    policy = DEFAULT_POLICY
    session = PseudonymizationSession("raw", policy, delta_days=30)
    processor = FhirProcessor(lexicon, policy, "fr")
    metadata = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
            "birthDate": "1932-05-04",
        }
    }
    result = processor.process_raw("Jean Cushing, syndrome de Cushing, TA 12/8.", metadata, session)
    validate_fhir_payload(result.payload)
    assert result.payload["resourceType"] == "Bundle"
    assert "birthDate" not in result.payload["entry"][0]["resource"]
    restored, _, _, _ = rehydrate_fhir_payload(
        result.payload,
        session.mapping_dict(),
        session.date_shifts,
        structured_restorations=session.structured_restorations,
    )
    assert restored["entry"][0]["resource"]["birthDate"] == "1932-05-04"
    attachment = result.payload["entry"][1]["resource"]["content"][0]["attachment"]
    decoded = base64.b64decode(attachment["data"]).decode()
    assert "Jean Cushing" not in decoded
    assert "syndrome de Cushing" in decoded


def test_collect_text_values_decodes_attachments(lexicon) -> None:
    note = "Jean Cushing, TA 12/8."
    document = {
        "resourceType": "DocumentReference",
        "id": "d5",
        "status": "current",
        "content": [
            {
                "attachment": {
                    "contentType": "text/plain",
                    "data": base64.b64encode(note.encode()).decode(),
                }
            }
        ],
    }
    values = collect_text_values(document)
    assert note in values


def test_rehydrate_fhir_attachment(lexicon) -> None:
    note = "Jean Cushing, TA 12/8."
    document = {
        "resourceType": "DocumentReference",
        "id": "d6",
        "status": "current",
        "content": [
            {
                "attachment": {
                    "contentType": "text/plain",
                    "data": base64.b64encode(note.encode()).decode(),
                }
            }
        ],
    }
    session = PseudonymizationSession("rehydrate", DEFAULT_POLICY, delta_days=30)
    processor = FhirProcessor(lexicon, DEFAULT_POLICY, "fr")
    metadata = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
        }
    }
    result = processor.process_fhir(document, metadata, session)
    restored, count, _, _ = rehydrate_fhir_payload(
        result.payload, session.mapping_dict(), session.date_shifts
    )
    decoded = base64.b64decode(restored["content"][0]["attachment"]["data"]).decode()
    assert "Jean Cushing" in decoded
    assert count >= 1
