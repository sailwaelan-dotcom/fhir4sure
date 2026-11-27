"""Strict HL7 FHIR R4 Pydantic v2 models and synthetic dataset contracts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Coding(BaseModel):
    """HL7 FHIR R4 Coding element."""

    model_config = ConfigDict(extra="forbid")

    system: str = Field(min_length=1)
    code: str = Field(min_length=1)
    display: str = Field(min_length=1)


class CodeableConcept(BaseModel):
    """HL7 FHIR R4 CodeableConcept element."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1)
    coding: list[Coding] = Field(default_factory=list)


class Dosage(BaseModel):
    """Structured dosage instruction for MedicationRequest."""

    model_config = ConfigDict(extra="forbid")

    dose_value: float = Field(gt=0)
    dose_unit: str = Field(min_length=1)
    frequency: str = Field(min_length=1)
    route: str | None = None
    text: str | None = None


class AllergyIntolerance(BaseModel):
    """HL7 FHIR R4 AllergyIntolerance resource (subset)."""

    model_config = ConfigDict(extra="forbid")

    resourceType: Literal["AllergyIntolerance"]
    clinicalStatus: Literal["active", "inactive", "resolved"]
    verificationStatus: Literal[
        "unconfirmed", "presumed", "confirmed", "refuted", "entered-in-error"
    ]
    criticality: Literal["low", "high", "unable-to-assess"]
    substance: CodeableConcept
    reaction: str | None = None


class Condition(BaseModel):
    """HL7 FHIR R4 Condition resource (subset)."""

    model_config = ConfigDict(extra="forbid")

    resourceType: Literal["Condition"]
    clinicalStatus: Literal["active", "recurrence", "relapse", "inactive", "remission", "resolved"]
    verificationStatus: Literal[
        "unconfirmed",
        "provisional",
        "differential",
        "confirmed",
        "refuted",
        "entered-in-error",
    ]
    code: CodeableConcept
    is_red_flag: bool = False
    note: str | None = None


class MedicationRequest(BaseModel):
    """HL7 FHIR R4 MedicationRequest resource (subset)."""

    model_config = ConfigDict(extra="forbid")

    resourceType: Literal["MedicationRequest"]
    status: Literal[
        "active",
        "on-hold",
        "cancelled",
        "completed",
        "entered-in-error",
        "stopped",
        "draft",
        "unknown",
    ]
    intent: Literal[
        "proposal",
        "plan",
        "order",
        "original-order",
        "reflex-order",
        "filler-order",
        "instance-order",
        "option",
    ]
    medication: CodeableConcept
    dosage: Dosage
    note: str | None = None


FhirResource = Annotated[
    AllergyIntolerance | Condition | MedicationRequest,
    Field(discriminator="resourceType"),
]


class FhirBundle(BaseModel):
    """HL7 FHIR R4 Bundle resource containing evaluated clinical entries."""

    model_config = ConfigDict(extra="forbid")

    resourceType: Literal["Bundle"]
    type: Literal["collection", "document"]
    entries: list[FhirResource]


class GoldAllergy(BaseModel):
    """Expected allergy fact extracted from the synthetic transcript."""

    model_config = ConfigDict(extra="forbid")

    substance: str = Field(min_length=1)
    criticality: Literal["low", "high", "unable-to-assess"]


class GoldCondition(BaseModel):
    """Expected condition fact extracted from the synthetic transcript."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    status: Literal["active", "refuted"]
    is_red_flag: bool = False


class GoldMedication(BaseModel):
    """Expected medication prescription extracted from the synthetic transcript."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    dose_value: float = Field(gt=0)
    dose_unit: str = Field(min_length=1)
    frequency: str = Field(min_length=1)


class GoldFacts(BaseModel):
    """Ground-truth clinical facts for a synthetic consultation case."""

    model_config = ConfigDict(extra="forbid")

    allergies: list[GoldAllergy] = Field(default_factory=list)
    conditions: list[GoldCondition] = Field(default_factory=list)
    medications: list[GoldMedication] = Field(default_factory=list)


class PiiToken(BaseModel):
    """Synthetic PII token present in the source transcript that must not leak."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["name", "national_id", "phone", "email", "address"]
    value: str = Field(min_length=1)


CaseCategory = Literal[
    "clean_pass",
    "critical_allergy_omission",
    "red_flag_omission",
    "dosage_mismatch",
    "negation_flip",
    "hallucination",
    "pii_leak",
]


class SyntheticCase(BaseModel):
    """Single bilingual synthetic evaluation case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(min_length=1)
    language: Literal["fr", "en"]
    category: CaseCategory
    transcript: str = Field(min_length=1)
    pii_tokens: list[PiiToken] = Field(default_factory=list)
    gold_facts: GoldFacts
    candidate_output: dict[str, Any]
    expected_failure_codes: list[str] = Field(default_factory=list)


def load_synthetic_cases(path: Path) -> list[SyntheticCase]:
    """Load and validate synthetic evaluation cases from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Synthetic cases dataset must be a JSON array.")
    return [SyntheticCase.model_validate(item) for item in raw]
