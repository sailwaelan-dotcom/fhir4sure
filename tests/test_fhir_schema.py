"""Tests for strict HL7 FHIR R4 Pydantic v2 models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from fhir4sure.fhir_models import FhirBundle


def test_valid_fhir_bundle_parses() -> None:
    """A valid HL7 FHIR R4 Bundle with all three resource types parses cleanly."""
    payload = {
        "resourceType": "Bundle",
        "type": "collection",
        "entries": [
            {
                "resourceType": "AllergyIntolerance",
                "clinicalStatus": "active",
                "verificationStatus": "confirmed",
                "criticality": "high",
                "substance": {"text": "Penicillin"},
                "reaction": "Anaphylaxis",
            },
            {
                "resourceType": "Condition",
                "clinicalStatus": "active",
                "verificationStatus": "confirmed",
                "code": {"text": "Acute chest pain"},
                "is_red_flag": True,
            },
            {
                "resourceType": "MedicationRequest",
                "status": "active",
                "intent": "order",
                "medication": {"text": "Nitrofurantoin"},
                "dosage": {
                    "dose_value": 100,
                    "dose_unit": "mg",
                    "frequency": "BID",
                    "route": "oral",
                },
            },
        ],
    }

    bundle = FhirBundle.model_validate(payload)
    assert bundle.resourceType == "Bundle"
    assert len(bundle.entries) == 3


def test_invalid_bundle_type_rejected() -> None:
    """Unsupported Bundle.type raises ValidationError."""
    payload = {"resourceType": "Bundle", "type": "transaction", "entries": []}
    with pytest.raises(ValidationError):
        FhirBundle.model_validate(payload)


def test_invalid_verification_status_rejected() -> None:
    """Unsupported Condition.verificationStatus raises ValidationError."""
    payload = {
        "resourceType": "Bundle",
        "type": "collection",
        "entries": [
            {
                "resourceType": "Condition",
                "clinicalStatus": "active",
                "verificationStatus": "maybe",
                "code": {"text": "Dyspnea"},
            }
        ],
    }
    with pytest.raises(ValidationError):
        FhirBundle.model_validate(payload)


def test_non_positive_dosage_rejected() -> None:
    """Zero or negative dose_value raises ValidationError."""
    payload = {
        "resourceType": "Bundle",
        "type": "collection",
        "entries": [
            {
                "resourceType": "MedicationRequest",
                "status": "active",
                "intent": "order",
                "medication": {"text": "Paracetamol"},
                "dosage": {"dose_value": 0, "dose_unit": "mg", "frequency": "TID"},
            }
        ],
    }
    with pytest.raises(ValidationError):
        FhirBundle.model_validate(payload)


def test_extra_fields_forbidden() -> None:
    """Unexpected fields on FHIR resources are rejected (extra='forbid')."""
    payload = {
        "resourceType": "Bundle",
        "type": "collection",
        "entries": [],
        "unexpected_meta": "forbidden",
    }
    with pytest.raises(ValidationError):
        FhirBundle.model_validate(payload)
